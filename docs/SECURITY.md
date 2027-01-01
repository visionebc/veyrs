---
title: Security
purpose: Summarise VEYRS's security principles, controls and open security risks, and say how to report a vulnerability.
scope: How to report a vulnerability, the principles, and the canonical description of transport and headers, rate limiting, input handling, secrets at rest, audit, supply chain, release signing and the self-update split at 0.93.0; authentication and authorization are summarised here and specified in security/authentication.md and security/authorization.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/security/lockout.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/security/scope.py, backend/veyrs/services/net_guard.py, backend/veyrs/services/secret_storage.py, backend/veyrs/services/password_policy.py, backend/veyrs/schema_steps/step_auth.py, infrastructure/systemd/veyrs-api.service, infrastructure/nginx-veyrs-console.conf, docker/entrypoint.sh, docker/compose.yaml, scripts/veyrs-updater.sh, scripts/verify-release.sh, scripts/veyrs-docker-updater.sh, site/devref/data/schema.json, backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/permissions.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/secrets.py, backend/veyrs/security/secret_vault.py, backend/veyrs/config.py, backend/veyrs/main.py, backend/veyrs/observability.py, backend/veyrs/api/v1/auth.py, backend/veyrs/services/audit.py, scripts/publish-github.sh, release/allowed_signers]
related: [dev/security.md, security/security-architecture.md, security/authentication.md, security/authorization.md, security/risk-register.md, security/hardening.md, THREAT_MODEL.md, AI_SECURITY.md]
---

# Security

Security architecture, controls and reporting for VEYRS, checked against the code of release 0.93.0 on 2026-12-20. Sign-in, tokens, MFA and API keys are specified in [Authentication](security/authentication.md), roles, tenant isolation and team scope in [Authorization](security/authorization.md); the trust boundaries and the one-row-per-control status map are in [Security architecture](security/security-architecture.md), and what is known to be weak is in the [risk register](security/risk-register.md) and the findings of the [developer security review](dev/security.md#findings). The other topics below have their only home on this page.

## Reporting a vulnerability

Email the maintainers. Do not open a public issue. Include a proof of concept
and the affected version. We aim to acknowledge within two business days.

## Principles

- **Server-side authorization, always.** Nothing is enforced only in the UI.
  `tests/test_phase10_hardening.py::test_every_route_is_protected` walks the live
  application and fails the build if a new route forgets.
- **Defence in depth.** Tenant isolation is PostgreSQL RLS plus per-query
  `organization_id` filters, so one missing filter is caught by the database —
  provided the application role is not a superuser or `BYPASSRLS` (see
  [Authorization](security/authorization.md#4-tenant-isolation-as-a-security-control)).
- **Least privilege.** Fourteen role presets mapped to operational personas, not to
  generic admin/editor/viewer tiers.
- **Fail closed on authorization, degrade on availability controls.** A
  permission check that cannot be evaluated denies. A rate limiter whose backing
  store is down falls back to a per-process window instead of refusing requests —
  it must not become the outage it was meant to prevent.

## Authentication

Local Argon2id passwords (installation floor 12 characters, per-organization
policy), then LDAP / Active Directory, then RADIUS; OIDC single sign-on with
PKCE. Platform administrators are never delegated to a directory or SSO. Short
JWT access tokens (permissions re-read from the database on every request, so a
revoked role takes effect on the next call), rotating refresh tokens with
per-sign-in reuse detection, Argon2id-hashed API keys that act for their creator
and expire within 365 days by default (SEC-03, fixed in 0.93.0), separate agent
tokens, optional or organization-required MFA (TOTP, e-mail, Telegram, recovery
codes) that also applies to SSO sign-ins without a provider second factor
(SEC-04, fixed in 0.93.0), and per-source back-off with an account lock. Every
property with its source line: [Authentication](security/authentication.md).

## Authorization

`resource:action` permissions (200, validated at import time, so a typo cannot
fail open), 14 additive built-in roles, no deny rules; nobody but a superuser
grants more than they hold, `role:admin` included (SEC-06, fixed in 0.93.0).
Cross-tenant objects answer **404**, and a switched-off optional module answers
404 before authorization. Tenant isolation is PostgreSQL row level security
(`FORCE ROW LEVEL SECURITY`) plus per-query `organization_id` filters; the API
refuses to start under a role that bypasses RLS. Team scope narrows assets,
findings and tickets inside a tenant. Installation-wide pages need a platform
administrator. Model, counts, guards and the public routes:
[Authorization](security/authorization.md).

## Transport and headers

The shipped vhost (`infrastructure/nginx-veyrs-console.conf`) listens on plain
HTTP port 80, and the container console on 8080. Since 0.42.0 (native) and
0.57.0 (Docker) a platform administrator can install a web certificate in the
console and nginx serves it on 443; otherwise put a TLS-terminating proxy
(TLS 1.2/1.3) in front. The native API binds `127.0.0.1` only
(`infrastructure/systemd/veyrs-api.service:29`); in the container stack it
listens on the stack network (`VEYRS_BIND_HOST`, default `0.0.0.0`,
`docker/entrypoint.sh:11`), publishes no port, and is reached through the
console container, whose port is bound to loopback by default
(`VEYRS_HTTP_BIND`, `docker/compose.yaml:133`).

Every API response carries (`SECURITY_HEADERS`, `backend/veyrs/observability.py:38-52`):

```
Strict-Transport-Security   X-Content-Type-Options: nosniff
X-Frame-Options: DENY       Referrer-Policy: no-referrer
Content-Security-Policy     Permissions-Policy
Cross-Origin-Opener-Policy  Cross-Origin-Resource-Policy
```

The console vhost adds the same set except the two `Cross-Origin-*` headers
(`infrastructure/nginx-veyrs-console.conf:30-36`); since 0.41.0 every location
keeps it (risk R-27, fixed: `/static/` uses `expires`, the health-check location
repeats the headers). The Docs Center is served under `/docs-center/` of the
product-site vhost, whose location restates the conservative headers and adds
HSTS and its own CSP (`script-src 'self'`; inline styles allowed for the colour
swatches and generated diagrams; `infrastructure/nginx-veyrs-web.conf:54-64`,
guarded by `tests/test_fix_deploy.py::test_the_product_site_serves_the_docs_center_with_its_own_policy`;
SEC-13, fixed in 0.93.0). The rest of the product site has a `script-src 'none'`
policy (`Content-Security-Policy` at server level,
`infrastructure/nginx-veyrs-web.conf:22-29`). The node's default server
(`infrastructure/nginx-veyrs-docs.conf`) no longer serves any page: it answers
301 to the same path under `/docs-center/` for the retired documentation host
name and proxies only the API, the probes and the address-restricted `/metrics`.

CORS is an explicit origin allow-list (`VEYRS_CORS_ORIGINS`, empty by default,
`backend/veyrs/config.py:107`); the code does not refuse `*` if an operator
lists it, so keep it to the console's own origins.

## Rate limiting

Two tiers (`security/ratelimit.py`):

- `/auth/login`, `/auth/refresh`, `/auth/mfa*`, `/auth/password*`, `/auth/me/email`,
  and since 0.93.0 the SSO paths `/auth/oidc/*` and `/auth/sso` (SEC-18)
  (`AUTH_PATH_MARKERS`, `backend/veyrs/security/ratelimit.py:49-50`) — strict
  per-source-IP budget (default 10/min). Keyed on IP, not on
  the submitted email, or an attacker rotates the email field and never hits it.
  Raise `VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` for offices behind one NAT address.
- everything else — per verified identity (below), default 240/min.

The caller's address is `request.client.host`, and the application never reads
`X-Forwarded-For` itself: uvicorn resolves the address through its trusted-proxy
list (`VEYRS_FORWARDED_ALLOW_IPS`, default `127.0.0.1`), so it is the nearest
untrusted hop. The header's first entry is whatever the caller sent, so reading
it would let any caller mint a fresh identity per request. Behind a second proxy
list both proxies in `VEYRS_FORWARDED_ALLOW_IPS`; with the default, every caller
behind a further proxy shares the proxy's address, its auth budget and its
lockout source (SEC-02).

For the general tier the bucket key is a VERIFIED identity: the subject of a
bearer token whose signature and expiry check out, or an API key that this
worker has already verified. Anything else (no credential, junk, a key not yet
verified) is keyed by the client address, so rotating junk credentials buys
nothing; the auth tier is keyed by IP.

Redis-backed in production. If Redis is unreachable, a worker uses an
in-process window and asks Redis again every 30 seconds; the fallback is
per-worker, so with N workers it permits roughly N × the configured rate while
it lasts — stated here rather than being quietly wrong. A Redis error is
counted in the in-process window and logged; it never fails the request.

## Input handling

- **SQL injection** — SQLAlchemy parameter binding throughout. The natural-language
  search path never produces SQL: the model emits JSON against a closed grammar,
  and VEYRS compiles the query itself.
- **XXE** — every XML path (document ingestion, Nessus/Qualys/Greenbone imports)
  parses with entity declarations refused. Uploaded scanner exports are
  attacker-influenced input.
- **XSS** — the API returns JSON. The console builds its HTML in JavaScript and
  escapes values with `esc()`; its CSP allows only same-origin scripts, and its
  `innerHTML` sinks have not been audited one by one (R-16, SEC-12).
- **SSRF** — outbound calls go only to administrator-configured base URLs (AI
  providers, ITSM connectors, scanners, CMDB sources, feeds), never to a URL taken
  from an ordinary request. Since 0.41.0 every connector call goes through one
  guard (`services/net_guard.py`, risk R-09): the host is resolved and every
  address checked. Link-local and cloud-metadata addresses (169.254.0.0/16,
  `fd00:ec2::254`, Alibaba Cloud's metadata address), the unspecified address, multicast and
  reserved ranges are always refused; an IPv6 address that wraps an IPv4 one (mapped, NAT64
  `64:ff9b::/96`, 6to4) is judged by the IPv4 one; loopback only with
  `VEYRS_OUTBOUND_ALLOW_LOOPBACK=true`; private ranges are allowed by default
  because on-premise installations reach NetBox or Jira on the LAN, and refused
  with `VEYRS_OUTBOUND_ALLOW_PRIVATE=false`. Redirects are not followed. Against
  DNS rebinding, the clients built with `client_kwargs(..., guard=True)` (asset
  sources, scanners, and the module clients: XDR, SBOM, ClickHouse, identity
  graph, intelligence sources, TIP feeds, Sentinel devices / metrics / SATOM
  peer, secret-scanning fetches) resolve and judge the host again **at connect
  time** and connect to that address, never re-resolving (TLS still verifies the
  name; `net_guard.guarded_transport`). The one-shot calls (ITSM / Confluence
  connectors, outgoing webhooks, AI providers and their sign-in, the OIDC provider,
  the metrics queries of business services) do the same through
  `outbound_proxy.guarded_client`. A call that leaves through an outbound proxy is
  checked before the request only: the proxy resolves the name. The OIDC discovery document, signing keys and the token endpoint
  the discovery document names pass the guard too, and so does the trust-store
  probe of the platform administrators (which also connects to the judged
  address). Private ranges stay allowed by default because those features reach
  LAN systems (list in `services/net_guard.py`). LDAP certificate verification
  cannot be switched off in production (`ldap_auth.validate`); a configuration
  saved with it off keeps working and logs a warning at every bind. The same
  helper covers asset sources, ITSM and Confluence connectors, scanners and AI
  providers; the e-mail relay and Telegram endpoints are operator settings, not
  tenant settings, and are not checked. Execution-agent targets keep their own
  reserved-address check. Since 0.58.0 every outbound HTTP client can route
  through an installation-wide proxy set by a platform administrator
  (`services/outbound_proxy.py`), and TLS verification uses the installation
  trust store (0.40.0, `services/trust_store.py`).
- **Stored credentials stay where they were entered** — an edit that changes the
  scheme, host or port of a connection, or switches its certificate verification
  off, answers 422 (`enter the credential again: the address changed`) unless it
  brings the credential again; whoever may edit a connection cannot read its
  credential and must not have it sent to a server of their own. A changed path
  is not a new address, except for the generic ITSM webhook, where the path says
  who receives it. One helper, `net_guard.keep_credential`, covers asset sources
  (and the NetBox explorer), ITSM and Confluence connectors, scanners, XDR,
  directories, repositories, clusters, feeds, the SATOM peer, metrics endpoints,
  IP-blocking firewalls, LDAP and OIDC sign-in, the outbound proxy and the update
  repository; AI providers apply the same rule by host. An intelligence source
  keeps its credential in a separate form: clear it, save the address, enter it
  again.
- **Upload limits** — nginx refuses bodies over 128 MB
  (`client_max_body_size`) before they reach the API. The API then enforces
  32 MB for documents, 128 MB for scanner exports, 64 MB for CMDB exports and
  agent results, 8 MB for compliance imports and 1 MB for inbound ITSM
  webhooks.
- **Zip/XML bombs** — extraction is bounded by size and character count.

## Secrets

| Secret | Storage |
|---|---|
| User passwords | Argon2id hash, irreversible |
| API keys | Argon2id hash of the secret + public prefix (refresh tokens and MFA recovery codes are SHA-256) |
| Third-party credentials | Fernet, `v1:` prefixed, `security/secrets.py` — or an external vault (`VEYRS_SECRET_BACKEND`, below) |
| Session signing key | `VEYRS_SECRET_KEY`, ≥32 chars. Unset, each process generates a random key (sessions do not survive a restart or cross workers); production refuses to start without it since 0.41.0 |
| Data key | `VEYRS_ENCRYPTION_KEY`, generated by `veyrs keygen` |

`assert_production_safe()` refuses to boot production with debug on, no secret
key, the bootstrap database password, a non-HTTPS public URL, an SMTP host
without a sender, a derived (unset) encryption key or one also listed as
previous, or an incomplete vault block (`assert_production_safe`,
`backend/veyrs/config.py:340-362`). The public URL is required, but only the
e-mail digest uses it, for its triage link (`backend/veyrs/services/digest.py:363`);
SLA and workflow notifications carry relative links such as `/findings/<id>`
(`backend/veyrs/services/sla.py:559`, `backend/veyrs/services/workflow.py:113`). A derived key is
tied to `SECRET_KEY`, so rotating the session secret would silently orphan every
stored third-party credential.

`VEYRS_ENCRYPTION_KEY` can be rotated without losing a credential:
`VEYRS_ENCRYPTION_KEY_PREVIOUS` holds earlier keys that decrypt but never
encrypt, and `veyrs secrets rekey --apply` re-seals every local copy under the
current key. Procedure: [DISASTER_RECOVERY.md §Planned key rotation](DISASTER_RECOVERY.md#planned-key-rotation-the-old-key-is-known).

Credential values are not returned by the read APIs; the only responses that
carry a secret are the one-time ones (a new API key, a TOTP enrolment secret,
recovery codes), shown once at creation.

### Secrets at rest

VEYRS has to replay third-party credentials, so they are reversibly protected,
never hashed. The complete list is the registry in
`services/secret_storage.py` (`COLUMNS`, `SETTINGS_SECRETS`, `GLOBAL_COLUMNS`,
`INSTALLATION_SECRETS`; a test fails if a new `*_enc` column is not in it):

| Where | What |
|---|---|
| `ai_providers.api_key_enc`, `ai_providers.auth_secret_enc` | AI provider API keys; the client secret of providers that sign in with an expiring token (0.42.3) |
| `itsm_connectors.credentials_enc` | ITSM / documentation connector credentials (ServiceNow, Jira, Confluence, webhook) |
| `itsm_connectors.inbound_secret_enc` | HMAC secret for inbound ITSM webhooks |
| `scanner_connectors.credentials_enc` | Scanner API credentials |
| `asset_sources.credentials_enc` | CMDB / NetBox / inventory source credentials |
| `threat_sources.credentials_enc` | Intelligence source credentials |
| `webhook_endpoints.secret_enc` | Outbound webhook signing secrets (0.93.0): generated at `POST /api/v1/notifications/webhooks` or rotated at `.../{webhook_id}/secret` (`notification:admin`, shown once; `create_webhook`, `backend/veyrs/api/v1/notification_admin.py:135-197`); every delivery is HMAC-signed (`sign_webhook`) and its URL passes `net_guard` on each attempt (`_send_webhook`, `backend/veyrs/services/notifications.py:449-487`) |
| `tip_feeds.credentials_enc`, `soar_webhooks.secret_enc`, `xdr_connectors.credentials_enc` | TIP feed credentials, SOAR inbound webhook secrets, XDR connector secrets (modules) |
| `users.mfa_secret` | TOTP shared secrets |
| `organizations.settings.ldap.bind_password_enc`, `.radius.secret_enc`, `.oidc.client_secret_enc` | LDAP / AD service-account password, RADIUS shared secret, OIDC client secret |
| `bizservice_settings.metrics_token_enc`, `cloud_clusters.token_enc`, `identity_directories.secret_enc`, `secret_repositories.token_enc`, `sentinel_peers.token_enc`, `sentinel_settings.metrics_token_enc` | Module credentials (a module table that does not exist yet is skipped) |
| `web_certificates.key_sealed`; `installation_settings` `update.git` token, `outbound_proxy` password, `intel_plus` credentials | Installation-wide: handled once per run of `veyrs secrets status/migrate/rekey/gc` without `--org` |

`VEYRS_SECRET_BACKEND` decides where they live:

| Mode | Stored value | Where the credential is | Exposed to whoever reads this host's disk? |
|---|---|---|---|
| `local` (default) | `v1:<fernet>` | Database, encrypted with `VEYRS_ENCRYPTION_KEY` from `.env` on the same host | **Yes** — key and ciphertext sit side by side |
| `mirror` | `vm1:<uuid>:<fernet>` | External vault **and** the database copy | **Yes** — the local copy is still there. A migration step, not a control |
| `vault` | `vault:<uuid>` | External vault only (HashiCorp Vault / OpenBao, KV v2) | **No** for the credentials. The AppRole secret-id file is on the host, so a full host compromise can still log in to the vault *while the role is valid* — bound the role with CIDR and TTL limits, and revoke it to cut access off |

Properties held by the code and asserted by `tests/test_phase48_secret_vault.py`:

* `decrypt()` follows the stored prefix, not the current mode: a `vault:` row
  stays readable after the mode is switched back to `local`, as long as the
  vault settings are present (and says which settings are missing otherwise).
* In `vault` mode a credential that cannot be read **raises** (`SecretError`,
  surfaced by the API as `503 secret_storage_unavailable` with a generic
  message). It is never returned as empty: an empty password sent to a
  directory or an ITSM locks the service account out. LDAP refuses to bind with
  a stored password it cannot read; MFA refuses the login (fail closed).
* In `vault` mode a write the vault refuses raises instead of quietly keeping
  the credential on the host. `mirror` degrades to a local-only copy with a
  warning, which `veyrs secrets status` then counts as `local`.
* Only the vault token is cached; every credential read is a vault read, so the
  vault audit log is complete.
* The vault's own configuration is environment-only (never in the database the
  vault is protecting), and the secret-id / token are read from files, not from
  environment variables (`/proc/<pid>/environ`, `docker inspect`). A
  world-readable credential file is refused.
* The status endpoint `GET /api/v1/secret-storage` (`settings:admin`, refused to
  team-scoped identities, `backend/veyrs/api/v1/admin.py:689-709`) names the vault address and counts, never a token, a
  secret-id or a value. There is no web endpoint that migrates: that is
  `veyrs secrets migrate` on the host.

**Availability trade-off.** In `vault` mode the vault becomes a dependency of
every feature that needs a credential, including MFA sign-ins and LDAP
sign-ins. Plan the vault's availability (or keep a local break-glass
administrator without MFA-in-vault) accordingly.

## Audit

Three logs that the application only appends to, because they answer three
different questions:

- `audit_log` — who changed which business object (ITIL/ISO evidence)
- `auth_events` — authentication outcomes (SOC use). Read with
  `GET /api/v1/auth-events` (`audit:read`), isolated per organization by its own
  row policies
- `ai_audit_log` — every AI call: provider, model, classification, decision

"Append-only" is enforced in the database: a trigger refuses `UPDATE`, `DELETE`
and `TRUNCATE` on the three logs except retention deletes run under
`SET LOCAL veyrs.audit_prune = 'on'` by the table owner and foreign-key
cascades. Since 0.94.0 the API and the workers can connect as a role that does
not own the tables (`VEYRS_API_DB_ROLE`, `.env.api`): it holds only `SELECT` and
`INSERT` on the three logs, cannot disable the trigger or drop a policy, and the
retention exit does not apply to it. Since 0.96.0 the installers and updates
create it wherever they manage the database (risk R-05, SEC-08,
[hardening](security/hardening.md#sec-08-the-apis-database-role)). A failed
audit write of an ordinary action is logged at ERROR and the request proceeds;
for a security-relevant action (roles, API keys, users, updates, web
certificate, module switches, trust store, the organization's authentication
and secret-storage settings: `FAIL_CLOSED_PREFIXES` / `FAIL_CLOSED_ACTIONS`,
`backend/veyrs/services/audit.py:91-106`) it is re-raised, so the request fails
and its change rolls back (SEC-15, fixed in 0.93.0). A client `X-Correlation-ID` is kept only if
it is at most 64 characters of `[A-Za-z0-9._:-]` (longer values are truncated,
anything else is replaced by a UUID), so it can no longer make the write fail
(risk R-04, fixed in 0.41.0).

Report exports are audited as egress (`backend/veyrs/api/v1/reports.py:188`).
Retention: `veyrs prune` deletes old rows by the retention settings and the
hourly maintenance tick runs it (`backend/veyrs/services/tick.py:237`). A blocked AI call is audited too: a block
that leaves no trace is indistinguishable from a call that never happened.

## Build and supply chain

The documentation site generators (`site/build.py` with `site/devref/`, and
`site/web/build_web.py`) import only the Python standard library — **zero
third-party dependencies**, on purpose: the public host of a security product
should not drag in an npm or pip dependency tree that then needs auditing.

Backend dependencies are pinned to exact versions with the sha256 of every
published file (`requirements.txt`, regenerated by `scripts/freeze-deps.sh`,
never hand-edited; since 0.41.0). Since 0.93.0 the test tooling (`pytest` and
its dependencies) has its own hashed lock, `requirements-dev.txt`, that only a
node running the suite installs. The repository ships no CI pipeline; the test
suite runs through `scripts/test.sh` (risk R-21, partially fixed). The OSV
lookup of 2026-11-17 found advisories in 10 of the then 54 pins; after the
0.41.0 upgrades `scripts/osv-check.py` reported none on the same day
([risk R-01](security/risk-register.md#r-01-dependency-vulnerabilities-high-p1)).
Repeated on 2026-12-27 for 0.122.1: `pypdf` was raised to 7.4.2 for a High
advisory; `pillow` 13.0.0 keeps a Moderate one that has no fixed release.
`scripts/sbom.sh` writes a CycloneDX SBOM from the lock; it is not part of the
signed `SHA256SUMS`.

### Release signing

A `.sha256` downloaded from the same place as its asset proves **integrity**,
not **origin**: whoever can replace the asset can replace its checksum. From
0.33.0 each GitHub release therefore also carries:

| Asset | What it is |
|---|---|
| `SHA256SUMS` | the SHA-256 of every other asset of the release |
| `SHA256SUMS.sig` | an OpenSSH signature over `SHA256SUMS` (`ssh-keygen -Y sign`, namespace `veyrs-release`, principal `release@veyrs`, ed25519) |

The public key is `release/allowed_signers` in the repository. No new tool is
involved: `ssh-keygen` from OpenSSH 8.1+ ships on every supported distribution.

- **Publishing** (`scripts/publish-github.sh --release`) signs with the key named
  by `VEYRS_RELEASE_SIGNING_KEY` (a path; the file must not be readable by group
  or other), verifies the signature against `release/allowed_signers` before
  uploading anything, and **refuses to publish unsigned** unless `--unsigned` is
  given — which it then announces as an unsigned release.
- **Installing**: `veyrs-setup.sh` is downloaded on its own, so it carries an
  **embedded copy** of the key (a test fails if the copy and
  `release/allowed_signers` differ). It verifies the signature, then the
  tarball's hash from the signed list, before extracting. A missing or
  unverifiable signature is fatal unless `--allow-unsigned`, also for releases
  before 0.33.0, which were never signed; a present but wrong signature is
  always fatal.
- **Updating in place** from a release: the root updater verifies with the key
  of the **installed** tree and refuses anything unsigned — there is no override.
  An update from a git tag is verified against signers only the host controls
  (`VEYRS_UPDATE_GIT_ALLOWED_SIGNERS`, else the installed
  `release/allowed_signers`). The one exception is the host owner's: a
  repository pinned in `.env` together with `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1`
  (`verify_git`, `scripts/veyrs-updater.sh`).
- **No key, no trust**: if `release/allowed_signers` holds the marked
  placeholder, every consumer reports "cannot verify", never success. The
  tree contains a real public key. `scripts/verify-release.sh DIR` checks a
  directory of assets and exits 3 (unsigned), 4 (bad signature), 5 (hash
  mismatch) or 6 (cannot verify).

**Container images.** A registry tag can be moved by whoever holds the registry
token, so the release also signs what the tags must point at: `SHA256SUMS` lists
`IMAGE_DIGESTS`, one `name:<version>@sha256:...` per published image.
`docker/veyrs-docker.sh up` verifies it with `release/allowed_signers` of the
installed tree and writes the digest behind the tag in `.env` before the first
pull. A list that is altered, signed by another key or incomplete stops `up`
before anything is pulled. A release that has none (every release published
before `IMAGE_DIGESTS` existed), or a host that cannot reach the release page, is
pulled by tag with a warning.

The offline image bundle (`veyrs-images-<v>-amd64.tar.gz`, attached by
`scripts/publish-images.sh`) is not covered by `SHA256SUMS`. It has its own
`.sha256` and `.sha256.sig`, signed with the release key; `veyrs-docker.sh load`,
`veyrs-setup.sh --images` and a console update refuse a bundle without them.
`--allow-unsigned` (the first two only) accepts a missing signature, for a bundle
you built yourself, never a wrong one.

### Self-update privilege split

The API process never updates itself. A platform administrator's "apply" is
audited (`software.update.requested`) and becomes one JSON file — a version and
who asked, nothing secret — in `/var/lib/veyrs/update-requests`, the only path
outside `var/` the sandboxed API may write. The root `veyrs-updater.service`
(started by `veyrs-updater.path`) does the verification, the pre-update backup
hook, the install and the health check, and parses nothing from the request but
a version string. The hook must be root-owned and not writable by group/other,
and may not live where the API can write. Since 0.43.0 the updater can also
install a `vX.Y.Z` tag from a git repository configured in `.env` or by a
platform administrator (sealed token). A console repository's tag must verify
against signers the host controls (`.env` or the installed release key); the
console can neither set nor widen them, so a platform administrator can point the
updater at a repository but cannot make it install a tag nobody the host trusts
signed (SEC-01, fixed). Since 0.56.0 a Docker install is updated by the host
`veyrs-docker-updater` path unit; the API still has no Docker socket and no root.

## Test coverage of security properties

The security-relevant tests in `tests/` assert, among others:

- every route rejects anonymous callers (walked mechanically)
- a token from one tenant cannot read another's objects
- role permissions are enforced per route
- confidential data cannot reach an external AI provider under default policy
- secrets and PII are stripped before any provider sees the prompt
- prompt injection in ingested content blocks the call and is audited
- a hallucinated field, team or query operator is rejected, not executed
- XXE is refused in both document and scanner-import paths
- validation errors never echo submitted values
- production configuration guards actually raise

## Open security risks

The full list with evidence and priorities is the
[risk register](security/risk-register.md) and the
[developer security review](dev/security.md#findings); the ones that matter most:

1. **Dependency advisories are re-checked by hand** (`scripts/osv-check.py`);
   there is no CI scan and the SBOM is not in the signed `SHA256SUMS` (R-21).
2. **With an external PostgreSQL the API may still be the table owner.**
   Since 0.96.0 `install.sh`, the Docker stack and every update create the
   API's non-owner role whenever they manage the database (R-05, SEC-08,
   [hardening](security/hardening.md#sec-08-the-apis-database-role)). With
   `--skip-postgres` or an external database whose login cannot create roles,
   the operator creates it; until then the API logs a warning at start-up.
3. **Outbound connections to private ranges are allowed by default**, and
   a call through an outbound proxy is checked before the request only, because
   the proxy resolves the name (R-09, SEC-16).
4. **Behind a further reverse proxy** every caller shares the proxy's address,
   auth budget and lockout source unless both proxies are trusted (SEC-02,
   needs manual verification of the deployment).
5. **Tokens live in `localStorage`** and the console's `innerHTML` sinks have
   not been audited one by one; the CSP is the compensating control (R-16,
   SEC-12).
6. **Off-host logical dumps are copied unencrypted** (SEC-14; the backup host's
   key can be pinned since 0.93.0).
7. **Two timers run as root by design**: `veyrs-modules-sync` (starts and stops
   module units) and `veyrs-tls-sync` (installs the web certificate into nginx).
   The API (since 0.41.0, R-06) and the digest and intelligence ticks (SEC-05)
   run as `veyrs` with the same systemd sandbox.
8. **SAML** is not implemented; OIDC, LDAP / Active Directory and RADIUS are.
9. **No external penetration test** has been performed against this build.
10. **Database failover is manual** — the application nodes are redundant, but
   promoting the PostgreSQL standby is an operator step and Redis is not
   replicated (see [High availability](HIGH_AVAILABILITY.md)). The in-process
   rate-limit fallback applies if Redis is absent.

Fixed in 0.93.0: SEC-01 (root updater and console git source), SEC-03 (API
keys outliving their creator), SEC-04 (SSO under an organization MFA
requirement), SEC-05 (digest and intelligence ticks as `veyrs`), SEC-06 (`role:admin` ceiling), SEC-07 (background-job principal
check), SEC-09 (inbound webhook replay and oracle), SEC-10 (`?lease_token=`),
SEC-11 (Sentinel feed token in the URL), SEC-13 (Docs Center headers), SEC-15
(security-relevant audit writes fail closed), SEC-17 (cross-tenant superuser
branch), SEC-18 (SSO paths in the strict rate tier), plus encrypted values
outside the secret-storage registry.
