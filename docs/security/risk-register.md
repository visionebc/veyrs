---
title: Security risk register
purpose: Record the security risks found while auditing VEYRS 0.39.1 against its code, with evidence, impact, recommendation, priority and their status at release 0.93.0.
scope: Findings from reading the backend, nginx and systemd configs, container stack, scripts and the pinned dependency list, plus read-only checks on a running node on 2026-11-17; statuses re-verified in the code of 0.93.0. No attack was executed and no write request was sent.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/security/ratelimit.py, backend/veyrs/security/lockout.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/secrets.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/services/oidc_auth.py, backend/veyrs/services/net_guard.py, backend/veyrs/schema_steps/step_auth.py, backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/knowledge.py, backend/veyrs/main.py, install.sh, scripts/publish-github.sh, scripts/publish-images.sh, infrastructure/nginx-veyrs-console.conf, docker/console.conf, docker/env.example, frontend/console/app.js, frontend/console/index.html, backend/veyrs/observability.py, backend/veyrs/services/audit.py, backend/veyrs/models/audit.py, backend/veyrs/api/v1/auth.py, backend/veyrs/services/search.py, backend/veyrs/security/scope.py, backend/veyrs/config.py, infrastructure/systemd/veyrs-api.service, scripts/public-export.sh, requirements.txt, docker/compose.yaml]
related: [dev/security.md, security/security-architecture.md, security/hardening.md, security/authorization.md, security/authentication.md, THREAT_MODEL.md, SECURITY.md]
---

# Security risk register

How to read this register. **Severity** is High, Medium or Low, judged on impact if exploited and on how reachable the weakness is in a standard deployment. **Priority** is P1 (fix before the next release), P2 (next release) or P3 (backlog). **Basis** says how the finding was established: *Read* means derived from reading code or config; *Live* means observed with a read-only request on a running node; *Query* means an external advisory lookup. No finding below was exploited. Where reachability depends on framework behaviour or on a proxy that was not tested, the entry says so. The **Evidence** paragraph of a fixed item describes the 0.39.1 code it was found in (file and function names; line numbers only where the cited code is unchanged). The **Status** paragraph describes the code of release 0.93.0 and was re-verified on 2026-12-20, with `path:line` evidence at that release (every reference was re-pointed through the 0.91.0 to 0.93.0 diff, and the statuses this release changed were re-read in the code).

The [Developer Documentation security review](../dev/security.md#findings) (findings SEC-01 to SEC-18, VEYRS 0.90.1) overlaps this register; where both describe the same issue, the entry below names the SEC finding. Issues recorded only there: SEC-01 (a platform administrator could point the root updater at an unsigned git source; fixed: console repositories need a tag signed by a host-listed key), SEC-03 (API keys outlived their creator; fixed), SEC-06 (`role:admin` had no ceiling; fixed), SEC-09 (ITSM inbound webhook replay and 404/401 oracle; fixed), SEC-10 (deprecated `?lease_token=`; removed), SEC-11 (Sentinel feed token in the URL path; header form added, path no longer logged by the shipped vhosts), SEC-14 (unencrypted off-host dumps; open: since 0.93.0 the copy can pin the backup host's key with `REMOTE_KNOWN_HOSTS`, `infrastructure/backup/veyrs-pgdump.sh:44-49,132-138`, but the archive is still copied unencrypted) and SEC-17 (dead cross-tenant superuser branch in the JWT resolver; removed).

## Summary

| ID | Title | Severity | Priority | Basis | Status |
|---|---|---|---|---|---|
| R-01 | Pinned dependencies carried known vulnerabilities (98 advisories in 10 of 54 packages on 2026-11-17) | High | P1 | Query | Fixed in 0.41.0; re-queried 2026-12-27 for 0.122.1: 1 Moderate advisory with no fix (`pillow`) |
| R-02 | Internal git history contains a plaintext administrator password and a database dump | High | P1 | Read | Not a bug (verified 2026-11-17) |
| R-03 | Global search ignores team scope | Medium | P1 | Read | Fixed in 0.41.0 |
| R-04 | A client-supplied correlation id can make audit writes fail silently | Medium | P1 | Read | Fixed in 0.41.0 |
| R-05 | Audit trails are not append-only at the database; `auth_events` has no tenant policy and no read API; owner separation pending | Medium | P2 | Read | Fixed in 0.96.0 (append-only 0.41.0; owner separation SEC-08: 0.94.0, installers' and updates' default 0.96.0) |
| R-06 | The native API service runs as root | Medium | P2 | Read, Live | Fixed in 0.41.0 |
| R-07 | MFA cannot be enforced per organization | Medium | P2 | Read | Fixed in 0.41.0 |
| R-08 | Access tokens survive logout and password change | Medium | P2 | Read | Fixed in 0.41.0 |
| R-09 | Outbound connector URLs have no private-address guard | Medium | P2 | Read | Partially fixed in 0.41.0; DNS rebinding closed for the guarded clients in 0.93.0 (SEC-16); private default and pre-request-only checks open |
| R-10 | OIDC accepts a missing `email_verified` claim and links by e-mail | Medium | P2 | Read | Fixed in 0.41.0 |
| R-14 | Rate-limit identity for non-auth routes is attacker-chosen | Medium | P2 | Read | Fixed in 0.41.0 |
| R-21 | Supply chain: no hashes, no CI scan, no SBOM | Medium | P2 | Read | Partially fixed in 0.41.0; no CI, SBOM unsigned |
| R-23 | Application-layer tenant filter is a convention, not a guard | Medium | P2 | Read | Fixed in 0.41.0 |
| R-11 | OIDC `state` is not bound to the initiating browser | Low | P3 | Read | Fixed in 0.41.0 |
| R-12 | SSO sign-in ignores account lock and clears it | Low | P3 | Read | Fixed in 0.41.0 |
| R-13 | Account lockout can be used to deny service, including to administrators | Low | P3 | Read | Fixed in 0.41.0 |
| R-15 | Refresh family equals user; refresh ignores lock state | Low | P3 | Read | Fixed in 0.41.0 |
| R-16 | Tokens are stored in `localStorage` | Low | P3 | Read | Accepted (SEC-12) |
| R-17 | OpenAPI schema is public in production | Low | P3 | Live | Fixed in 0.41.0 |
| R-18 | Production boot does not reject an unset secret key | Low | P3 | Read | Fixed in 0.41.0 |
| R-19 | Container stack defaults to `development` mode | Low | P3 | Read | Partially fixed in 0.41.0; `env.example` still opts into development |
| R-20 | Hand-written HKDF | Low | P3 | Read | Fixed in 0.41.0 |
| R-22 | Test database URL present in the production environment file | Low | P3 | Live | Fixed in 0.41.0 |
| R-24 | Password verification endpoints do not charge the lockout budget | Low | P3 | Read | Fixed in 0.41.0 |
| R-25 | Rate limiter never retries Redis once it has fallen back | Low | P3 | Read | Fixed in 0.41.0 |
| R-26 | Delivered-code attempt counter is not atomic | Low | P3 | Read | Fixed in 0.41.0 |
| R-27 | nginx locations with their own `add_header` drop the security headers | Low | P3 | Read | Fixed in 0.41.0 |
| R-28 | Redis has no authentication by default | Low | P3 | Read | Fixed in 0.41.0 |

IDs are stable; they are not renumbered when items are fixed.

**Totals (re-verified against release 0.93.0 on 2026-12-20).** 28 risks: **23 fixed** (R-01, R-03, R-04, R-05 since 0.96.0, R-06, R-07, R-08, R-10 to R-15, R-17, R-18, R-20, R-22 to R-28), **3 partially fixed** with an open remainder (R-09, R-19, R-21), **1 accepted** (R-16), **1 not a bug** (R-02). No R status changed between 0.41.0 and 0.93.0. The residuals recorded against fixed items in the developer security review were closed in 0.93.0 — R-07 (SEC-04), R-08 (SEC-03, SEC-07), R-14 (SEC-18), R-06 (SEC-05), R-27 (SEC-13), R-04 (SEC-15) — except SEC-02 (R-13, R-14; needs manual verification of the deployment); R-09 keeps an open remainder after SEC-16.

## R-01 Dependency vulnerabilities (High, P1)

**Status: Fixed in 0.41.0.** Re-queried on 2026-11-17 against the new lock (55 pins, `scripts/osv-check.py`): **0 advisories in 0 packages**. Upgrades: `pypdf` 6.15.0 to 6.21.4, `python-multipart` 0.0.20 to 0.0.31, `starlette` 0.41.3 to 1.3.1 (with `fastapi` 0.115.6 to 0.134.0, the first release family that allows Starlette 1.x and the floor `>=0.46`), `pillow` 12.3.0 to 13.0.0 (now a direct pin), `certifi` 2026.7.22 to 2026.10.18, `dnspython` 2.8.0 to 2.9.2, `pyasn1` 0.6.4 to 0.6.5, `pytest` 8.3.4 to 9.0.3. `python-jose` 3.3.0 (an unfixed advisory, GHSA-3qf3-8w2g-rqmx) and its dependencies `ecdsa` and `rsa` were removed and replaced by `PyJWT` 2.15.1: local tokens (HS256) in `security/auth.py` and OIDC ID-token verification (RS/PS/ES against the provider JWKS, `at_hash` checked by hand) in `services/oidc_auth.py`. The algorithm allow-lists are unchanged. Since 0.93.0 the test tooling has its own hashed lock, `requirements-dev.txt` (`-r requirements.txt` plus 5 pins: `pytest` 9.0.3, `pluggy`, `iniconfig`, `packaging`, `Pygments`; `requirements-dev.txt:1-23`), installed only on a node that runs the suite; production nodes install `requirements.txt` alone. Re-verified at 0.93.0: `requirements.txt` holds 50 pins (`requirements.txt:314` `fastapi` 0.134.0, `requirements.txt:872` `pypdf` 7.4.2 since 0.122.1, `requirements.txt:954` `starlette` 1.3.1, `requirements.txt:869` `PyJWT` 2.15.1) and no `python-jose`, `ecdsa` or `rsa` pin. Re-queried on 2026-12-27 for 0.122.1: `pypdf` 6.21.4 had a High advisory (GHSA-vxwm-8m4v-3m2w, memory exhaustion from a crafted PDF), fixed by 7.4.2; `pillow` 13.0.0 has a Moderate one (GHSA-rr9w-vmjp-9cg9) with no fixed release. Re-run `scripts/osv-check.py` before every release.

**Method.** On 2026-11-17 the 54 exact pins of `requirements.txt` were submitted to the public OSV service (`https://api.osv.dev/v1/querybatch`, package name, ecosystem `PyPI` and version only), then each advisory was fetched for severity and fix versions. `pip-audit` was not used. The versions installed on the primary application node match the pins (checked by listing the package directories read-only). OSV reports 149 records (98 distinct GitHub advisories plus their `PYSEC` aliases) against **10 of 54** packages. The other 44 packages had no advisory at query time. Results change daily; re-run the query (see [hardening.md](hardening.md)).

| Package (pinned) | Advisories | Worst severity | Fixed in | Reachable in VEYRS? |
|---|---|---|---|---|
| `pypdf` 6.15.0 | 29 (18 High, 10 Medium, 1 Low) | High | 6.21.4 | Yes. User-uploaded PDFs are parsed in the API process (`backend/veyrs/services/documents.py`); denial of service by CPU or memory exhaustion from a crafted file. Needs `document:write`. |
| `python-multipart` 0.0.20 | 7 | High | 0.0.31 | Yes, probably before authentication. FastAPI parses a multipart body before it resolves dependencies, so the parser is reachable on every route with upload or form parameters (23, per `pyproject.toml`). Not exercised here. Advisories include unbounded multipart part headers and quadratic parsing. |
| `starlette` 0.41.3 | 7 (3 High) | High | 1.3.1 | Partly. GHSA-86qp-5c8j-p5mr ("BadHost"): a malformed `Host` header makes `request.url.path` differ from the routed path, bypassing path-based middleware. `RateLimitMiddleware` decides exemptions and the auth tier from `request.url.path` (`backend/veyrs/security/ratelimit.py`). Reachable only if the front proxy forwards such a header; nginx normally rejects it, but this was not tested. Others: Range-header DoS in `FileResponse`, form limits ignored. |
| `pillow` 12.3.0 | 43 (5 Critical, 24 High) | Critical | 13.0.0 | Unlikely. Installed as a dependency of `reportlab`; VEYRS does not import it (`grep` over `backend/`). Reachable only if report generation decodes untrusted images. Pin and upgrade anyway. |
| `certifi` 2026.7.22 | 1 | Critical | 2026.10.18 | Yes, indirectly. The bundle trusts roots the advisory says are compromised; affects TLS verification of every outbound `httpx` call (feeds, IdP, vault, ITSM). |
| `dnspython` 2.8.0 | 2 | High | 2.9.2 | Low. Resolver DoS; transitive via `email-validator`. |
| `pyasn1` 0.6.4 | 4 | High | 0.6.5 | Low. BER decoding DoS; used by `ldap3` on answers from the configured directory. |
| `python-jose` 3.3.0 | 3 (2 Critical) | Critical | 3.4.0 for two; none for GHSA-3qf3-8w2g-rqmx | **Not exploitable as configured.** The algorithm-confusion advisories need an HS algorithm verified with an asymmetric key. Local tokens allow only HS256/384/512 with a symmetric secret (`backend/veyrs/config.py`); the OIDC verifier allow-lists RS/PS/ES algorithms only (`backend/veyrs/services/oidc_auth.py`). The library is still flagged by every scanner and is unmaintained in practice. |
| `ecdsa` 0.19.2 | 1 | High (timing, Minerva) | none listed | Not reachable: pulled by `python-jose`, no ECDSA signing by VEYRS. |
| `pytest` 8.3.4 | 1 | Medium | 9.0.3 | Development only (`pyproject.toml` optional `dev`), but it is in the production lock file. |

**Impact.** Remote denial of service of the API by a low-privilege user (pypdf) or by an anonymous one (multipart); possible bypass of the rate-limit tiers (starlette, conditional); weakened outbound TLS trust (certifi).

**Recommendation.**

1. Upgrade `pypdf`, `python-multipart`, `certifi`, `dnspython`, `pyasn1` now; they are drop-in. Re-run the full test suite.
2. Move FastAPI to a release compatible with a fixed Starlette (>= 1.3.1 per the advisories); this is a framework upgrade, plan and test it.
3. Pin `pillow >= 13.0.0` explicitly (it is currently implicit through `reportlab`).
4. Replace `python-jose` with a maintained JWT library and drop `ecdsa`; keep the algorithm allow-lists.
5. Split dev dependencies out of the production lock (`pytest`).
6. Make the check recurring (R-21).

Meanwhile, cap the multipart surface at the proxy: keep `client_max_body_size` as low as your largest legitimate upload.

## R-02 Secrets in the internal git history (High, P1)

**Evidence (0.39.1).** `scripts/public-export.sh` stated that the internal history "carries a plaintext administrator password and a full production database dump in 72 of its commits", and the script deliberately publishes a single squashed commit for that reason. It also lists `.bootstrap-credentials` as a plaintext administrator password file to exclude.

**Impact.** Anyone with read access to the internal repository (or any clone or mirror of it) can recover a credential and a data set. The public export protects only the public repository.

**Recommendation.** Confirm that the exposed administrator credential has been rotated and that no production account still uses it. Treat the dump's contents as disclosed to everyone with repository access: rotate any secret that was in it (encryption key, API keys, connector credentials) per the key-rotation procedure in the recovery manual. Restrict the internal repository, and run a secret scanner over history before any other export. Do not rewrite history without planning, but do not leave the credential valid.

**Status: Not a bug.** Verified 2026-11-17: no object under var/backups or .bootstrap-credentials in any ref of the internal repository (history rewritten 2026-11-11). At 0.91.0 the comment says so (`scripts/public-export.sh:27-33`), and `.bootstrap-credentials` stays on the export's exclusion list (`scripts/public-export.sh:71,89`). The repository history was not re-scanned on 2026-12-20. Clones that predate the rewrite may still hold the old objects.

## R-03 Global search ignores team scope (Medium, P1)

**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `search` takes the caller's `TeamScope` (`backend/veyrs/services/search.py:78`) and narrows vulnerabilities, findings, assets and tickets exactly like the list endpoints (`backend/veyrs/services/search.py:130-182`); `/search`, `/search/semantic` (`backend/veyrs/api/v1/knowledge.py:718-745`) and the assistant's grounding (`backend/veyrs/api/v1/ai.py:552-555`) pass `principal.scope`. Documents, knowledge articles and news are not team-owned and are unchanged.

**Evidence.** `GET /api/v1/search` and `/search/semantic` (`backend/veyrs/api/v1/knowledge.py`, search routes, at 0.39.1) pass only `permissions` and `is_superuser` to `services/search.py`, which has no scope parameter; its finding, asset and ticket queries filter by `organization_id` and permission only (`backend/veyrs/services/search.py`). The router's tag `intelligence & knowledge` is in `EXEMPT_TAGS` (`EXEMPT_TAGS`, `backend/veyrs/security/scope.py:84-86`; still exempt at 0.91.0), so `enforce_route_policy` lets restricted principals through.

**Impact.** A team-restricted user holding `finding:read`, `asset:read` or `ticket:read` can discover titles, hostnames, risk scores and states of findings, assets and tickets that belong to other teams, defeating the purpose of team scope.

**Recommendation.** Apply `scope.assets/findings/tickets` to the search queries, or refuse restricted principals on these two routes (`refuse_if_restricted`) until they are scope-aware. Add a test that walks every route reachable by a restricted principal, like the existing anonymous walk.

## R-04 Correlation-id header can suppress audit rows (Medium, P1)

**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `sanitize_correlation_id` keeps the client's `X-Correlation-ID` only when it matches `[A-Za-z0-9._:-]` (truncated to 64 characters); anything else is replaced by a UUID (`backend/veyrs/observability.py:212-234`). Audit insert failures of ordinary actions are logged and the request proceeds; since 0.93.0 a failed write of a security-relevant action (`FAIL_CLOSED_PREFIXES`, `FAIL_CLOSED_ACTIONS`: role, API key, user, update, web certificate, module switch, trust store and the organization's authentication and secret-storage settings) is re-raised, so the request fails and its change rolls back (`backend/veyrs/services/audit.py:91-106,144-147`; SEC-15, fixed).

**Evidence.** The correlation id is taken from `X-Correlation-ID` unchanged (`backend/veyrs/observability.py`, `RequestContextMiddleware`) and copied into audit writes (`backend/veyrs/api/v1/auth.py` `login`, `backend/veyrs/security/deps.py` `audit_actor`). The columns are `VARCHAR(64)` in `audit_log` and `auth_events` (`backend/veyrs/models/audit.py:63,90` at 0.91.0). `audit.record` and `record_auth` catch every exception and only log it (`record`, `record_auth`, `backend/veyrs/services/audit.py`). CORS explicitly allows this header (`backend/veyrs/main.py:106-107`).

**Impact.** By the code, a header longer than 64 characters makes the audit INSERT fail inside its savepoint and the row is dropped while the request itself succeeds. A caller who knows this can act (including failed or successful logins) without leaving `auth_events` or `audit_log` rows. Lockout still counts because it lives on the user row. This was derived from reading and not exercised, because crafted requests were out of scope.

**Recommendation.** Validate the header (for example `^[A-Za-z0-9._-]{1,64}$`, else generate a UUID). Independently, make audit-write failures visible: increment a metric and alert on `audit write failed` log lines.

## R-05 Audit trails are not enforced append-only (Medium, P2)

**Evidence (0.39.1).** The `models/audit.py` docstring said "the DB role used by the API is granted INSERT and SELECT only (see infrastructure/rls.sql)". The file `infrastructure/rls.sql` does not exist in the repository. The container initdb script makes the application role the **owner** of its database (`docker/initdb.d/10-app-role.sh`), and owners may update and delete. Separately, `auth_events` was skipped by RLS (`RLS_TABLES_SKIP` in `backend/veyrs/cli.py`; since 0.41.0 it has its own policies instead) and nothing in `backend/veyrs/api/` reads it, so authentication events can only be reviewed with direct SQL.

**Impact.** An attacker who gains the application's database credentials (or code execution) can alter or delete audit history; the documented "append-only" property holds only for application code paths. The SOC log cannot be used through the product, and its tenant isolation relies on a column filter nobody queries.

**Recommendation.** Either create the restricted role and `REVOKE UPDATE, DELETE, TRUNCATE` on the three audit tables (and ship the SQL the model comment promises), or correct the comment and documentation. Expose `auth_events` through an `audit:read` endpoint scoped by organization, give it a strict RLS policy, and define a retention job for all three logs.


**Status: Fixed in 0.96.0 (partially fixed in 0.41.0, re-verified at 0.93.0).** Fixed: the trigger `veyrs_audit_append_only` refuses UPDATE, DELETE and TRUNCATE on the three audit tables except retention deletes under `SET LOCAL veyrs.audit_prune = 'on'` and FK cascades (`backend/veyrs/schema_steps/step_auth.py:49-89`); `auth_events` has its own row policies (`veyrs_auth_events_read`, `veyrs_auth_events_insert` in the live schema); `GET /api/v1/auth-events` with `audit:read` (`backend/veyrs/api/v1/admin.py:1606`); the model docstring describes the trigger (`backend/veyrs/models/audit.py:10-18`). Retention: `veyrs prune` deletes by the retention settings and the hourly maintenance tick runs it (`backend/veyrs/services/tick.py:237`). **0.94.0 (SEC-08):** the API and the workers can connect as a role that owns no table (`VEYRS_API_DB_ROLE`, `.env.api`, `backend/veyrs/services/db_roles.py`): it holds only SELECT and INSERT on the three audit tables, the prune policies are created `TO` the table owner and the trigger's retention exit checks the owner, so neither `ALTER TABLE ... DISABLE TRIGGER` nor `veyrs.audit_prune` works from it (`tests/test_sec08_api_role_0940.py`). **0.96.0:** `install.sh` (also on every update), the Docker stack and its updates create that role wherever they manage the database (`tests/test_installers_api_role_0960.py`). Remains for the operator: an external database whose login cannot create roles ([hardening.md](hardening.md#sec-08-the-apis-database-role)); the API logs a warning at start-up while it is the owner.

## R-06 API service runs as root (Medium, P2)

**Evidence (0.39.1).** `infrastructure/systemd/veyrs-api.service` set `User=root`; on 2026-11-17 a running node showed the uvicorn process owned by `root`. Mitigations existed: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, a single writable path and `MemoryDenyWriteExecute`. The container images run as UID 10001 (`docker/Dockerfile:87`).

**Impact.** A code-execution bug in the API (see R-01) lands as root inside the sandbox, with read access to `.env` (encryption key, secret key, database password) and all of `/opt/veyrs`.

**Recommendation.** Run as a dedicated unprivileged user that owns only `/opt/veyrs/var`, keep `.env` readable by that user alone (`0600`), and let the root-owned updater and backup units remain separate. Add `CapabilityBoundingSet=` (empty) and `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`.

**Status.** Fixed in 0.41.0; re-verified at 0.93.0. The unit runs as `veyrs` (`infrastructure/systemd/veyrs-api.service:14-15`) with an empty capability set and `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` (`infrastructure/systemd/veyrs-api.service:42-44`); `install.sh` creates the system account (`install.sh:1166`); `scripts/migrate-service-user.sh` moves existing nodes, with rollback. The updater stays a separate root unit (`infrastructure/systemd/veyrs-updater.service:11`). `veyrs-digest.service` and `veyrs-intel-sync.service` run as `veyrs` with the API's sandbox too since 0.93.0 (SEC-05; `scripts/migrate-service-user.sh` moves an installed root copy); `veyrs-modules-sync` and `veyrs-tls-sync` run as root by design (they start and stop the module units and install the web certificate into nginx; `infrastructure/systemd/veyrs-modules-sync.service:9-12`, `infrastructure/systemd/veyrs-tls-sync.service:9-11`).

## R-07 MFA cannot be enforced per organization (Medium, P2)

**Evidence.** MFA is enrolled by each user (`mfa_enroll`, `mfa_activate`: `backend/veyrs/api/v1/auth.py:1461-1558`); at 0.39.1 nothing read an organization or role policy to require it. OIDC could require an `amr` claim (`require_mfa_amr`), but SSO bypassed VEYRS MFA by design.

**Impact.** Privileged local accounts (the platform administrator in particular, who cannot use SSO) can run on a password alone indefinitely, and account takeover of any user needs only the password.

**Recommendation.** Add an organization setting "require MFA" enforced at login for local and directory credentials, with a grace period and an operator break-glass (`veyrs mfa-reset` already exists), and make MFA mandatory for `is_superuser` accounts.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. Per-organization `require_mfa` via `PUT /api/v1/mfa-policy` (`settings:admin`, `backend/veyrs/api/v1/admin.py:216`); an account without a factor, platform administrators included, gets an enrolment-only token from its password (`backend/veyrs/api/v1/auth.py:613-625`); a password-only session from before the switch ends at its next refresh (`backend/veyrs/api/v1/auth.py:789-794`). No grace period: enrolment is immediate but never a lock-out. **SEC-04 (fixed):** when the organization requires MFA, an SSO sign-in whose provider reports no second factor in `amr` opens enrolment (no factor yet) or asks for the VEYRS code (`oidc_exchange`, `backend/veyrs/api/v1/auth.py:1749-1815`); a session with a second factor from the provider or VEYRS is recorded as `sso_mfa`, one without as `sso`, and an `sso` session ends at refresh once the organization requires MFA and the account has no factor (`backend/veyrs/api/v1/auth.py:789-794,1807-1809`).

## R-08 Access tokens survive logout and password change (Medium, P2)

**Evidence.** `logout` and `change_password` revoked refresh tokens only (`backend/veyrs/api/v1/auth.py` `logout`, `change_password`, at 0.39.1); access tokens were stateless with no `jti` denylist (`backend/veyrs/security/auth.py`). Deactivating a user does take effect immediately because state is re-read (`_principal_from_jwt`, `backend/veyrs/security/deps.py:140-141` at 0.91.0). The lifetime is `VEYRS_ACCESS_TOKEN_MINUTES`: 30 by default (`access_token_minutes`, `backend/veyrs/config.py:70`); the `.env` that `install.sh` writes sets 60 (`install.sh:1116`), as observed on the inspected node on 2026-11-17.

**Impact.** A stolen access token keeps working for up to its lifetime after the owner signs out or changes the password.

**Recommendation.** Keep the lifetime short (15 minutes), and store a per-user `tokens_valid_after` timestamp compared with `iat` in `_principal_from_jwt`; set it on logout, password change, MFA reset and role-set changes.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `users.token_version` is carried as `tv` in every access token (from `token_version`, `backend/veyrs/security/auth.py:105`) and compared in `_principal_from_jwt` (`backend/veyrs/security/deps.py:151-154`); `end_sessions` bumps it and revokes the refresh rows (`backend/veyrs/security/auth.py:148-157`), called by logout, password change, `veyrs mfa-reset`, deactivation and deletion. Not bumped by the automatic lockout, on purpose. The default lifetime is unchanged (30 minutes). The tokens also carry `perms` and `su` claims (`backend/veyrs/security/auth.py:98-99`); they are informational, because `_principal_from_jwt` re-reads permissions and the superuser flag from the database (`backend/veyrs/security/deps.py:171-181`). **Residuals in the developer review, both fixed:** the background-job middleware now runs the full principal check (`tv`, active user and organization) before queueing (SEC-07), and an API key is refused once its creator is deactivated or deleted and never holds more than the creator holds now (SEC-03).

## R-09 Connector URLs have no private-address guard (Medium, P2)

**Status: Partially fixed in 0.41.0; re-verified at 0.93.0.** `check_url` resolves the host and checks every address (`backend/veyrs/services/net_guard.py:85-99`) before any ITSM and Confluence (`backend/veyrs/services/itsm.py:69`), CMDB (`backend/veyrs/services/cmdb.py:370`), scanner (`backend/veyrs/services/scanners.py:106`) or AI-provider call (`backend/veyrs/services/ai/providers.py:220`), and before every outbound webhook delivery (`_send_webhook` in `backend/veyrs/services/notifications.py`); the optional modules' HTTP clients (for example `features/xdr/connectors.py`, `features/tip/http.py`, `features/intel_plus/http.py`) call it too. Link-local, cloud-metadata, unspecified, multicast and reserved addresses are always refused; loopback needs `VEYRS_OUTBOUND_ALLOW_LOOPBACK=true`; private ranges are allowed by default (on-premise NetBox/Jira) and refused with `VEYRS_OUTBOUND_ALLOW_PRIVATE=false`. **SEC-16:** the clients built with `client_kwargs(..., guard=True)` (asset sources, scanners, the module connectors) and the trust-store probe connect to the address judged at connect time, closing DNS rebinding for them, and so do the one-shot ITSM, webhook, AI-provider, OIDC and metrics calls (`outbound_proxy.guarded_client`); the OIDC discovery, keys and token endpoint pass the guard; LDAP certificate verification cannot be switched off in production. **Open:** private ranges are allowed by default (`outbound_allow_private`, `backend/veyrs/config.py:83`); there is no per-organization override; the e-mail and Telegram transports (operator-configured, not tenant-configured) are not checked.

**Evidence (0.39.1).** ITSM, scanner and CMDB clients called administrator-configured base URLs with only `follow_redirects=False` (`backend/veyrs/services/itsm.py`, `backend/veyrs/services/scanners.py`, `backend/veyrs/services/cmdb.py`); there was no loopback, link-local or RFC 1918 check, and scanner TLS verification can be switched off per connector (`verify_tls`, `backend/veyrs/services/scanners.py:92`). Execution-agent targets, by contrast, refuse reserved addresses (`_is_reserved`, `backend/veyrs/services/agents.py:481-490`).

**Impact.** In a multi-tenant installation, a tenant administrator (who can configure connectors) can make the API server request internal services or a cloud metadata endpoint; connector "verify" results are shown back to the caller. In a single-tenant installation the risk is limited to a compromised administrator.

**Recommendation.** Resolve the host before each request and refuse loopback, link-local, multicast and (configurable) private ranges unless an explicit allow-list entry exists; re-check after redirects (currently disabled); restrict who may disable TLS verification.

## R-10 OIDC accepts a missing `email_verified` and links by e-mail (Medium, P2)

**Evidence (0.39.1).** The callback rejected only `claims.get("email_verified") is False` (`oidc_callback` in `backend/veyrs/api/v1/auth.py`), so a provider that omitted the claim passed. The local account is found by exact e-mail match within the organization, and an existing local, password-holding account is signed in without any further proof.

**Impact.** If the configured identity provider lets users set an unverified address, such a user can sign in as the local account that owns that address (other than superusers).

**Recommendation.** Require `email_verified` to be present and true unless the organization explicitly opts out for a trusted IdP; prefer matching on the stable `sub` claim recorded at first link.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `email_verified` must be present and true (`backend/veyrs/services/oidc_auth.py:263-265`, checked at `backend/veyrs/api/v1/auth.py:1706`); there is no per-organization relaxation. Accounts are still matched by e-mail within the organization, not by `sub` (`backend/veyrs/api/v1/auth.py:1715-1716`).

## R-14 Rate-limit identity is attacker-chosen (Medium, P2)

**Evidence (0.39.1).** For non-auth paths the bucket key was a SHA-256 of the presented bearer token or the `X-API-Key` prefix, with no validation (`backend/veyrs/security/ratelimit.py`). Any random string yielded a fresh bucket of 240 requests per minute. The strict auth tier is keyed by IP and was not affected.

**Impact.** The general limit protects nothing against a determined client: unauthenticated requests with rotating junk credentials are never throttled beyond the fresh bucket, including expensive public paths (for example SSO start, which triggers an outbound discovery fetch) and invalid API keys (each valid-looking prefix costs an Argon2 verification only if the prefix exists).

**Recommendation.** Key unauthenticated or unverifiable requests by IP, and key by credential only after verification (move the check after `get_principal`, or maintain two buckets: IP and credential). Add an overall per-IP ceiling.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `_identity` keys the general bucket on the subject of a bearer token that verifies, or an API key already verified in that worker; anything else is the client address (`backend/veyrs/security/ratelimit.py:178-213`). No separate overall per-IP ceiling was added. **Residuals in the developer review:** with the default `VEYRS_FORWARDED_ALLOW_IPS=127.0.0.1` behind a further reverse proxy every caller resolves to the proxy address (SEC-02, needs manual verification of the deployment), and, fixed in 0.93.0, `/auth/oidc/` and `/auth/sso` are now in the strict tier's `AUTH_PATH_MARKERS` (`backend/veyrs/security/ratelimit.py:49-50`, SEC-18).

## R-21 Supply-chain controls are thin (Medium, P2)

**Status: Partially fixed in 0.41.0; re-verified at 0.93.0.** Done: `requirements.txt` carries the sha256 of every published file of every pin (`scripts/freeze-deps.sh` generates them from PyPI), and `install.sh` (`install.sh:1016`), `docker/Dockerfile` (`docker/Dockerfile:55`) and the release wheelhouse build and verification in `scripts/publish-github.sh` (`scripts/publish-github.sh:448,481`) install with `--require-hashes`; `scripts/sbom.sh` writes a CycloneDX 1.5 SBOM (name, version, purl, hashes) from the lock with the standard library only; `scripts/osv-check.py` queries OSV for every pin and exits 1 on any advisory (2 if OSV is unreachable), so it can gate CI or the release job. Tests: `tests/test_phase24_dependencies.py`. **Open:** the repository has no CI definition (no `.github` or other pipeline file), so nothing runs `osv-check.py` or a secret scanner automatically; `SHA256SUMS` lists only the setup script, the source tarball, the optional wheelhouse and their `.sha256` files (`base_assets`, `scripts/publish-github.sh:416-421`), so the SBOM is not in the signed list; the offline image bundle carries a `.sha256` (`scripts/publish-images.sh:271`) and, for Docker console updates, a `.sha256.sig` signed with the release key that `scripts/veyrs-docker-updater.sh` checks (`scripts/veyrs-docker-updater.sh:276-291`), but no `SHA256SUMS` entry.

**Evidence (0.39.1).** `requirements.txt` had exact versions but no hashes, and installs ran `pip install -r requirements.txt` without `--require-hashes` (`docker/Dockerfile`). The repository has no CI definition (no `.github`), no SBOM, no dependency or secret scanner configuration (searched: no `pip-audit`, `trivy`, `gitleaks` or `cyclonedx` outside unrelated parser code). The legacy threat model claimed "dependency and secret scanning in CI, SBOM generation"; that was not true of the repository and has been corrected. Positives (line numbers at 0.91.0): digest-pinned base images (`docker/Dockerfile:29,110`, `docker/compose.yaml:179,223`), a release-signing chain with an ed25519 key and an embedded verifier (`release/allowed_signers`, `veyrs-setup.sh`), an offline wheelhouse mode with `--no-index` (`install.sh:993-999`), and an `ip-guard` and public-export guard against leaking internals.

**Impact.** A compromised or typosquatted package, or a re-uploaded file under the same version, would install silently; R-01 shows the lock goes stale without anyone noticing.

**Recommendation.** Generate hashes (`pip-compile --generate-hashes` or `uv pip compile --generate-hashes`) and install with `--require-hashes`; run `pip-audit` (or OSV) and a secret scanner on every change and nightly; publish a CycloneDX SBOM with each release and sign it with `SHA256SUMS`; include the offline image bundle in `SHA256SUMS` (today it has only a `.sha256`).

## R-23 Application-layer tenant filter is a convention (Medium, P2)

**Evidence (0.39.1).** The module docstring of `backend/veyrs/db.py` and the legacy security documents described two independent layers, the first being `TenantSession.query()` refusing statements without an organization filter. No such method exists; `TenantSession` is an annotated session whose tenant is bound (`backend/veyrs/security/deps.py:333` at 0.91.0). Tenant safety of a query therefore comes from the author remembering `organization_id ==` plus RLS. RLS is the real control, and it is disabled for a superuser database role and permissive-when-unbound on four tables (`RLS_TABLES_PREAUTH`, `backend/veyrs/cli.py:82` at 0.91.0). The comment in `docker/initdb.d/10-app-role.sh` said "70 of VEYRS' 87 tables" while `init-db` applied policies to 72 of 89; since 0.41.0 it carries no count (`docker/initdb.d/10-app-role.sh:13`).

**Impact.** One missing filter combined with a misconfigured database role (superuser or `BYPASSRLS`, a common native-install mistake) is a cross-tenant leak with no error. Documentation overstates the independence of the layers.

**Recommendation.** Add a startup check that the application role is neither superuser nor `BYPASSRLS` and refuse to start in production otherwise (the verification query is in [hardening.md](hardening.md)); add a test that walks the tenant-scoped models and fails on unfiltered selects, or implement the guard the docstring describes; correct the docstring.


**Status.** Fixed in 0.41.0 within its scope; re-verified at 0.93.0. The production API refuses to start under a role that bypasses RLS (`rls_bypass_problem`, `backend/veyrs/security/tenant_guard.py:110-115`, called from `backend/veyrs/main.py:57-65`); an ORM hook flags tenant-table statements run with no tenant bound, logged under `VEYRS_DEBUG` (`_check`, `backend/veyrs/security/tenant_guard.py:78-101`); `tests/test_fix_auth.py` walks every GET route with it; the `db.py` docstring describes the convention (`backend/veyrs/db.py:1-12`). A query that is bound but forgets its own filter is still caught only by RLS, by design, and the API's role owns the tables unless the SEC-08 split is applied.

## R-11 OIDC `state` is not bound to the browser (Low, P3)

**Evidence.** `state` and the PKCE verifier live in Redis keyed by `state` only (`backend/veyrs/services/oidc_auth.py`, at 0.39.1); no cookie or session ties the callback to the browser that started the flow. The same applies to the post-callback handoff.

**Impact.** Login CSRF: an attacker can start a flow, complete it at the IdP, and induce a victim's browser to open the callback, signing the victim into the attacker's account (a confusion attack; it does not reveal the victim's data directly).

**Recommendation.** Bind the flow to a short-lived `HttpOnly`, `SameSite=Lax` cookie set at `start` and compared at `callback`.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. An HttpOnly, SameSite=Lax cookie scoped to `/auth/oidc`, set at `start`, holds a random binder whose hash is stored with the flow and then with the hand-off (`backend/veyrs/api/v1/auth.py:1635-1660`); callback and exchange refuse a browser that cannot present it (`backend/veyrs/api/v1/auth.py:1684-1693`).

## R-12 SSO ignores account lock and clears it (Low, P3)

**Evidence.** The callback and exchange check `is_active` and `is_superuser` but not `is_locked` or organization state, and the exchange sets `failed_logins = 0` and `locked_until = None` (`backend/veyrs/api/v1/auth.py` `oidc_callback`, `oidc_exchange`, at 0.39.1). `get_principal` still rejects locked users on the next request, but the successful exchange has already removed the lock.

**Impact.** An SSO sign-in resets a lock that password failures had set; locks cannot be used as a response to a compromised account that also has an SSO identity.

**Recommendation.** Refuse locked or inactive-organization users in callback and exchange, and do not reset the counters there.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. The callback refuses disabled organizations and locked users without clearing the lock (`backend/veyrs/api/v1/auth.py:1712-1738`), and the exchange refuses them again (`backend/veyrs/api/v1/auth.py:1764-1768`); only `lockout.unlock` and a successful password sign-in reset the counters (`backend/veyrs/security/lockout.py:173-186`).

## R-13 Lockout can deny service (Low, P3)

**Evidence (0.39.1).** Ten failures locked any account, including a platform administrator, for 15 minutes (`backend/veyrs/api/v1/auth.py`); the counter reset on lock, so ten more attempts after the lock expires repeat it. The per-IP login limit (10 per minute) permits exactly that from one address. There is no unlock endpoint or CLI command.

**Impact.** Anyone who knows an administrator's e-mail can keep the break-glass account locked.

**Recommendation.** Exempt known-good source networks, add progressive (exponential) delay instead of a flat lock for platform administrators, and add `veyrs unlock --email` for operators.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. Per-source exponential back-off, and an account-wide lock only from failures spread over at least four sources (`backend/veyrs/security/lockout.py:13-27`); `VEYRS_LOCKOUT_EXEMPT_NETWORKS` (`lockout_exempt_networks`, `backend/veyrs/config.py:72`); `veyrs unlock --email` on the host, audited as `user.unlock_by_operator` (`backend/veyrs/services/mfa_admin.py:165-187`). There is no unlock route and no console action: the operator command is the only way to lift a lock before it expires. A distributed attacker can still trip the account lock; exempt networks and `veyrs unlock` are the answer for administrators. Since 0.122.0 an IPv6 source is its /64 network, and a lock no longer interrupts open sessions. **Residual (SEC-02):** if the API sees every caller as the reverse proxy's address, all failures come from one "source" and the per-source back-off applies to everyone at once.

## R-15 Refresh-token family is the user (Low, P3)

**Evidence (0.39.1).** Every new login stored `family_id = user.id` (`_issue` in `backend/veyrs/api/v1/auth.py`), so detected reuse of any one refresh token revoked all of that user's sessions. `refresh` checked `is_active` and `is_deleted` but not `is_locked` or the organization state.

**Impact.** A user with several devices is signed out everywhere after one replay, and a locked user can keep refreshing (access tokens are rejected for locked users, so the practical effect is limited).

**Recommendation.** Use a new family id per login; reject locked users and inactive organizations in `refresh`.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. A sign-in starts a new family (`family_id or uuid.uuid4()`, `backend/veyrs/api/v1/auth.py:115`); reuse revokes that family only (`backend/veyrs/api/v1/auth.py:741-750`); refresh refuses inactive users and disabled organizations. Since 0.122.0 a locked user keeps the open session: refusing it let anyone who can fail sign-ins end somebody else's session.

## R-16 Tokens in `localStorage` (Low, P3)

**Status: Accepted risk; compensating controls re-verified at 0.93.0.** Moving the refresh token to an `HttpOnly` cookie was considered and declined for this round: the API authenticates with bearer tokens, a cookie session adds a CSRF surface (and `SameSite` alone does not cover the API clients and the SSO hand-off), and it would break non-browser API clients. What holds the risk down: (1) the console's CSP (`infrastructure/nginx-veyrs-console.conf:36`) is `default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`, so inline script, third-party script and any foreign origin (including exfiltration through `fetch`) are refused; `style-src` allows `'unsafe-inline'` for styles only. (2) `index.html` loads exactly two scripts, both same-origin files: `/theme-boot.js` (applies the stored theme before first paint) and `/app.js` (`frontend/console/index.html:16,185`), and `app.js` has no inline event-handler attribute; `tests/test_console_keyboard_a11y.py::test_the_console_csp_forbids_inline_script_and_foreign_origins` pins all three properties. (3) The CSP is set on the server and is not dropped for the HTML page (`location /` uses `expires`, not `add_header`; the health-check location repeats the headers, see R-27). (4) The access token lives 30 to 60 minutes; the refresh token rotates and reuse revokes the family; the console stores no other secret. (5) Output escaping goes through `esc()`; the `innerHTML` assignments were not individually audited and remain the residual risk (SEC-12). Revisit if the console ever needs a script from another origin, or if `'unsafe-inline'` for styles is exploited as a CSS-exfiltration route.

**Evidence.** The console stores access and refresh tokens in `localStorage` (`frontend/console/app.js:16-21` at 0.91.0). `frontend/console/app.js` contains 271 occurrences of `innerHTML` at 0.91.0 (181 at 0.39.1) that were not individually audited; the console loads no third-party script and its CSP forbids inline script (`infrastructure/nginx-veyrs-console.conf:36`).

**Impact.** Any cross-site-scripting bug exposes the refresh token (14 days).

**Recommendation.** Keep the strict CSP, audit the `innerHTML` call sites for escaping, and consider an `HttpOnly` `SameSite=Strict` cookie for the refresh token.

## R-17 Public OpenAPI schema in production (Low, P3)

**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `/docs`, `/redoc` and `/api/v1/openapi.json` are served only outside production, or with `VEYRS_EXPOSE_OPENAPI=true` (`expose_api_docs`, `backend/veyrs/main.py:76-87`; default off, `backend/veyrs/config.py:83`).

**Evidence.** At 0.39.1 `openapi_url` was always `/api/v1/openapi.json` (`backend/veyrs/main.py`) and listed in the public routes (`tests/test_phase10_hardening.py`, `PUBLIC_PATHS`); a running production node answered 200 anonymously. `/docs` and `/redoc` are off in production.

**Impact.** The full route, parameter and schema list is available to anonymous callers, easing reconnaissance (266 documented paths).

**Recommendation.** Serve the schema only when not in production, or require authentication; if it must stay public, document that it is public.

## R-18 Production boot accepts an unset secret key (Low, P3)

**Evidence.** An empty `VEYRS_SECRET_KEY` becomes a random per-process key (`backend/veyrs/config.py`) and at 0.39.1 `assert_production_safe()` did not check it. Only the container entrypoint refused (`docker/entrypoint.sh`). The installer generates one (`install.sh`).

**Impact.** A hand-built native install with four workers authenticates intermittently (each worker signs with its own key) and sessions do not survive a restart.

**Recommendation.** Make `assert_production_safe` fail when the secret key was not supplied.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `assert_production_safe` refuses a secret key that was not supplied (`secret_key_ephemeral`, `backend/veyrs/config.py:340-347`), and a supplied key shorter than 32 characters is refused at load (`backend/veyrs/config.py:269-270`).

## R-19 Container stack defaults to development mode (Low, P3)

**Evidence.** `docker/env.example` sets `VEYRS_ENVIRONMENT=development` (`docker/env.example:93` at 0.91.0). In that mode `assert_production_safe` is skipped, `/docs` and `/redoc` are served (`backend/veyrs/main.py:76-87`), and `/metrics` is open without a token (`backend/veyrs/main.py:140-164`); the console nginx returns 404 for `/metrics` (`docker/console.conf:184`) but proxies `/docs`.

**Impact.** An evaluation stack exposed beyond loopback runs without the production guards.

**Recommendation.** Keep the default for evaluation, but print a warning at start and document the switch to `production` in the Docker manual; `VEYRS_HTTP_BIND` already defaults to loopback.

**Status: Partially fixed in 0.41.0; re-verified at 0.93.0.** `compose.yaml` defaults `VEYRS_ENVIRONMENT` to `production` (`docker/compose.yaml:88`); `env.example` opts into `development` explicitly and `up` warns (`docker/veyrs-docker.sh:241-242`); `init` takes `VEYRS_ENVIRONMENT=production` plus an https `VEYRS_PUBLIC_BASE_URL` (`docker/veyrs-docker.sh:215-218`). **Open:** an operator who sets `development` explicitly, or keeps an older `docker/.env`, still runs without the production guards (the warning is the only control).

## R-20 Hand-written HKDF (Low, P3)

**Evidence (0.39.1).** `backend/veyrs/security/secrets.py` implemented RFC 5869 HKDF with an empty salt by hand, used only when no encryption key is configured. Production refuses that configuration (`assert_production_safe`, `backend/veyrs/config.py:340-357` at 0.91.0).

**Impact.** Negligible in production; the project rule is not to hand-roll key derivation.

**Recommendation.** Use `cryptography.hazmat.primitives.kdf.hkdf.HKDF` or remove the derived-key path.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `_hkdf_sha256` uses `cryptography`'s `HKDF` (`backend/veyrs/security/secrets.py:56,74-80`); byte-identical output was checked against fixed vectors from the previous implementation.

## R-22 Test database URL in the production environment file (Low, P3)

**Evidence.** On 2026-11-17 the production node's `.env` defined the key `VEYRS_TEST_DATABASE_URL` (key name observed live; value not read).

**Impact.** Running the test suite on that host could target a database it should not; tests create and delete tenants.

**Recommendation.** Remove the key from production environments; run tests only on a build host.

**Status.** Fixed in 0.41.0; re-verified at 0.93.0. The installer writes the test URL into a separate `.env.test` (0600), not into `.env` (`install.sh:1140-1151`); `scripts/test.sh` loads `.env.test` (`scripts/test.sh:21-25`); nothing under `backend/veyrs` reads the key. Nodes installed before 0.41.0 keep the line until it is moved by hand.

## R-24 Password endpoints do not charge the lockout budget (Low, P3)

**Evidence (0.39.1).** `/auth/password`, `/auth/mfa/disable` and `/auth/mfa/recovery-codes` verified the current password and returned a plain 401 or 422 on failure without `_spend_attempt` (`backend/veyrs/api/v1/auth.py`, at 0.39.1). They are covered only by the per-IP limit of 10 per minute.

**Impact.** Someone holding a stolen access token can guess the account password and second factor at 10 attempts per minute per source address without triggering lockout or audit rows (R-04 aside).

**Recommendation.** Charge failures to the same counter and record an `auth_events` row.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. Wrong passwords and codes on `/auth/password`, `/auth/mfa/disable` and `/auth/mfa/recovery-codes` are charged to the lockout budget and recorded in `auth_events` (`_charge`, `backend/veyrs/api/v1/auth.py:1358-1366`); a waiting source gets 429 (`_refuse_if_waiting`, `backend/veyrs/api/v1/auth.py:1344-1355`).

## R-25 Rate limiter stays in-process after one Redis failure (Low, P3)

**Evidence.** `_redis()` runs once per process; on failure it set `_redis_checked` and never retried (`backend/veyrs/security/ratelimit.py`, at 0.39.1).

**Impact.** If Redis is down when a worker first handles a request, that worker enforces per-process windows (about N times the budget across N workers) until restarted, even after Redis returns.

**Recommendation.** Retry the connection periodically (for example every 30 seconds).


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. A worker retries Redis every 30 seconds (`REDIS_RETRY_SECONDS`, `backend/veyrs/security/ratelimit.py:91-123`); a Redis error mid-request counts in the in-process window instead of allowing the request outright.

## R-26 Delivered-code attempt counter is not atomic (Low, P3)

**Evidence (0.39.1).** `check()` read the stored attempt record, incremented in Python and wrote it back (`backend/veyrs/security/mfa_delivery.py`). Concurrent guesses can all read the same count.

**Impact.** The five-guess limit per delivered code can be exceeded by parallel requests; the per-IP limit (10 per minute) and the shared lockout bound the practical effect.

**Recommendation.** Use an atomic `INCR` on a separate counter key.


**Status.** Fixed in 0.41.0; re-verified at 0.93.0. `check` increments an atomic counter per code before the comparison (`backend/veyrs/security/mfa_delivery.py:321-327`).

## R-27 Security headers dropped by nested `add_header` (Low, P3)

**Evidence.** nginx does not inherit `add_header` into a location that defines its own. `location /static/` and the health-check location defined `Cache-Control` headers (`infrastructure/nginx-veyrs-console.conf`, at 0.39.1), so those responses carried no CSP, `nosniff` or frame protections.

**Impact.** Minor; static CSS and probe responses. It becomes real if a script or HTML file is ever served from `/static/`.

**Recommendation.** Repeat the security headers in those locations or use an `include` snippet.

**Status.** Fixed in 0.41.0; re-verified at 0.93.0. The health-check location, the only one with its own `add_header`, repeats the server headers (`infrastructure/nginx-veyrs-console.conf:106-116`); `/`, `/static/` and the other static locations use `expires` (`infrastructure/nginx-veyrs-console.conf:44-81`); `tests/test_fix_deploy.py` guards every shipped vhost and the installer heredoc. **SEC-13 (fixed in 0.93.0):** the Docs Center, which went out from the `default_server` without CSP or HSTS, is now served under `/docs-center/` of the product-site vhost, whose location restates every server header and adds HSTS and a CSP with `script-src 'self'` (`infrastructure/nginx-veyrs-web.conf:54-64`; `test_the_product_site_serves_the_docs_center_with_its_own_policy`, `tests/test_fix_deploy.py:559-575`); the node's default server serves no page any more, only 301 redirects (`location /`, `infrastructure/nginx-veyrs-docs.conf:30-36`), the API, the probes and `/metrics`.

## R-28 Redis has no authentication by default (Low, P3)

**Evidence.** The code default `VEYRS_REDIS_URL` is `redis://127.0.0.1:6379/0` (`redis_url`, `backend/veyrs/config.py:96`); at 0.39.1 the container Redis ran without `requirepass` (`docker/compose.yaml`) on the internal network. Redis holds delivered MFA codes (hashed), OIDC flow state, RADIUS challenges and rate counters.

**Impact.** Anything that can reach the Redis port can read or write that state, including planting an MFA code hash for a known user id.

**Recommendation.** Bind Redis to loopback or the stack network only, and set a password in the URL (`redis://:CHANGE_ME@host:6379/0`) for any multi-host deployment.

**Status.** Fixed in 0.41.0 for the container stack; re-verified at 0.93.0. Redis starts with `--requirepass` from `VEYRS_REDIS_PASSWORD` (`docker/compose.yaml:247-249`), wired into `VEYRS_REDIS_URL` (`docker/compose.yaml:67`); `veyrs-docker.sh` generates it for an older `docker/.env` (`VEYRS_REDIS_PASSWORD`, `docker/veyrs-docker.sh:148-151`). A native install with a local Redis sets `requirepass` (reusing an existing one or generating it, `install.sh:926-938`); with no local Redis configuration it leaves authentication as it is (`install.sh:940-941`), and the code default above carries no password.

## Positive observations

Recorded so that readers can calibrate the register against what already works: generic authentication failures with timing equalization; refresh rotation with replay detection; argon2id for passwords and API-key secrets; MFA fail-closed behaviour; RADIUS Message-Authenticator mandatory; LDAP empty-password refusal; a mechanical anonymous route walk; unknown permission strings rejected at import; production boot guards for debug, bootstrap password, plain HTTP and derived encryption key; vault credential files refused when world-readable; systemd and container hardening; digest-pinned images; signed releases. These are documented with sources in the [security architecture](security-architecture.md).
