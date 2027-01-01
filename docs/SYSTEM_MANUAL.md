---
title: System manual
purpose: Operator's reference for what a VEYRS installation runs, every setting the process reads, the command line, the surfaces and routine operation.
scope: Units and timers, configuration reference with guidance, CLI commands, endpoints, logs and routine tasks; step-by-step runbooks are in the operations manual and the generated per-setting table in the configuration reference.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/config.py, backend/veyrs/cli.py, backend/veyrs/main.py, backend/veyrs/observability.py, backend/veyrs/security/ratelimit.py, backend/veyrs/services/mfa_admin.py, backend/veyrs/services/mfa_policy.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/services/radius_auth.py, backend/veyrs/services/oidc_auth.py, backend/veyrs/services/updates.py, backend/veyrs/services/software_inventory.py, backend/veyrs/services/network_requirements.py, backend/veyrs/services/tick.py, scripts/veyrs-updater.sh, infrastructure/systemd/veyrs-api.service, integrations/systemd/veyrs-intel-sync.service, install.sh]
related: [operations/README.md, operations/services.md, operations/monitoring.md, troubleshooting/README.md, reference/configuration.md, DEPLOYMENT.md, DISASTER_RECOVERY.md]
---

# System manual

What runs, what it reads, what it exposes, and what to do when one of those
stops. This is the **operator's** reference.

It deliberately does not repeat the other manuals:

| You want to | Read |
|---|---|
| Follow a runbook (install, services, upgrade, monitoring, backup, release) | [Operations manual](operations/README.md) |
| Find a symptom and its fix | [Troubleshooting](troubleshooting/README.md) |
| See every setting with its type and default | [Configuration reference (generated)](reference/configuration.md) |
| Install it from nothing | [Installation](operations/installation.md) |
| Deploy an upgrade | [Upgrade and rollback](operations/upgrade-rollback.md) |
| Use the product, screen by screen, with pictures | [User manual](manual/README.md) |
| Know why a screen answers what it answers | [Operator Reference](USER_MANUAL.md) |
| Administer a tenant from the console | [ADMIN_GUIDE.md](ADMIN_GUIDE.md) |
| Understand why it is built this way | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Query or operate the database | [DATABASE.md](DATABASE.md) |
| Wire an external system in | [INTEGRATIONS.md](INTEGRATIONS.md) |
| Recover from a disaster | [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md) |

---

## 1. What a VEYRS installation is made of

```text
                    ┌──────────── nginx ────────────┐
   browser ────────▶│ console (static)  ·  /api/v1 ─┼──▶ veyrs-api  (uvicorn, 4 workers)
   API client ─────▶│ TLS: here or an outer proxy   │       │  127.0.0.1:8000
                    └───────────────────────────────┘       │
                                                            ├──▶ PostgreSQL ≥ 15
                                                            └──▶ Redis  (rate limits, sign-in state)

   veyrs-agent  ──poll──▶ /api/v1/agents/…      (scanner runner; may live on another host)
   veyrs-intel-sync.timer ──every minute──▶ console refresh; hourly: NVD · EPSS · KEV · CWE · SLA evaluation
   veyrs-digest.timer     ──hourly tick──▶ per-organization daily digest
```

The core moving parts, all systemd (the jobs, modules-sync, tls-sync and diagnose timers and the optional-module workers are in [services](operations/services.md#unit-inventory-native-install)):

| Unit | Type | What it is | Fails how |
|---|---|---|---|
| `veyrs-api.service` | long-running | The API and everything the console talks to | Console shows nothing; `/healthz` dead |
| `veyrs-agent.service` | long-running | Pulls scan jobs and runs the scanners | Scans stay queued; no error in the UI until the lease is reaped |
| `veyrs-intel-sync.timer` → `.service` | oneshot, every minute since 0.59.0 (the hourly work is gated by `veyrs intel-refresh hourly-due`) | Asks *which feeds are due*, then runs them + `run-sla` + `maintenance` (notification dispatch, lease reaping, acceptance expiry, retention) and records its own start/result (`GET /intel/health` → `tick`) | Intelligence quietly ages; KEV is the one that hurts |
| `veyrs-digest.timer` → `.service` | oneshot, hourly | Asks *whose digest hour this is*, then sends | Nobody is told; nothing else breaks |
| nginx | long-running | Static console, reverse proxy (TLS if you add it) | Everything, from the outside |

What `install.sh` installs and enables, the unit files' hardening (`OOMPolicy=continue` on
the intel tick, no `ProtectHome` on the agent), the ticks' cadence (a tick, not a schedule:
the cadence lives in the database), the singleton rules and the nginx vhosts are specified
once, in [Services](operations/services.md#unit-inventory-native-install).

### 1.1 The same installation, in containers

`docker/compose.yaml` is the second supported shape (single node). Every unit above has a
counterpart that runs the same code: [Services, Docker Compose services](operations/services.md#docker-compose-services)
and the [Docker Compose manual](DOCKER_COMPOSE_MANUAL.md); the container-specific variables
live in `docker/env.example`, which `veyrs-docker.sh init` turns into a 0600 `.env`.

---

## 2. Configuration reference

Everything is environment-driven (12-factor). `/opt/veyrs/.env` is read at
process start — **changing it requires a restart**, and both timer units read it
through the same file.

All variables take the prefix `VEYRS_`. Unset means the default below.

> **`.env` is `0600 root:root`** (systemd reads it for the services) **and holds
> the two keys of §2.2**: the encryption key rotates only through the procedure there.

### 2.1 Identity and environment

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_APP_NAME` | `VEYRS` | Shown in the API title and `/healthz`. |
| `VEYRS_VERSION` | current release | **Read by `/healthz`.** It is bumped in `pyproject.toml` *and* `config.Settings.version`; only the second one is served. |
| `VEYRS_ENVIRONMENT` | `development` | `development` \| `staging` \| `production`. Production refuses to boot with an unsafe config (§2.9), hides `/docs` and `/redoc`, and makes `/metrics` 404 without a token. |
| `VEYRS_DEBUG` | `false` | Must be off in production; enforced. |
| `VEYRS_DEFAULT_LOCALE` | `en` | `en` \| `es` \| `de` \| `fr` \| `it`. Per-request `Accept-Language` overrides it. |

### 2.2 Cryptography and sessions

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_SECRET_KEY` | *(ephemeral)* | Signs JWTs. **≥ 32 characters.** Unset means a fresh random key per process — every restart invalidates every session, and four workers disagree with each other. **Production refuses to start without it** (§2.9, since 0.41.0); the container entrypoint also refuses. `install.sh` generates one. |
| `VEYRS_ENCRYPTION_KEY` | *(derived)* | Fernet key for secrets at rest. Generate with `veyrs keygen`. **Required explicitly in production**: a derived key is tied to `SECRET_KEY`, so rotating the session secret would silently orphan every stored third-party credential. |
| `VEYRS_ENCRYPTION_KEY_PREVIOUS` | *(empty)* | Earlier encryption keys, comma-separated, used to **decrypt only** during a key rotation. Set it, restart, run `veyrs secrets rekey --apply`, then empty it and restart again (DISASTER_RECOVERY.md, "Planned key rotation"). Production refuses a list that contains the current key. |
| `VEYRS_SECRET_FINGERPRINT_KEY` | *(empty: derived from `VEYRS_ENCRYPTION_KEY`, else `VEYRS_SECRET_KEY`)* | HMAC key for the fingerprints of exposed secrets (application security, module `secrets_exposure`). Only the fingerprint, the first 4 and last 2 characters and the location of a leaked credential are ever stored. Changing the key changes every fingerprint: known secrets stay, new sightings of the same secret open a new record. Set it explicitly if you plan to rotate `VEYRS_ENCRYPTION_KEY`. |
| `VEYRS_ACCESS_TOKEN_MINUTES` | `30` | Access-token lifetime. The `.env` that `install.sh` writes sets it to `60`, so a host install runs with 60 until you change it. |
| `VEYRS_REFRESH_TOKEN_DAYS` | `14` | Refresh-token lifetime. |
| `VEYRS_JWT_ALGORITHM` | `HS256` | `HS256` \| `HS384` \| `HS512`. |
| `VEYRS_PASSWORD_MIN_LENGTH` | `12` | Enforced server-side on every password set, including the request schemas of `POST /users` and `POST /auth/change-password` (a lower value is honoured, a higher one returns 422 rather than failing later). |
| `VEYRS_EXPOSE_OPENAPI` | `false` | Serve `/docs`, `/redoc` and `/api/v1/openapi.json` in production. Off by default because the schema is a map of every route; always served when `VEYRS_ENVIRONMENT` is not `production`. |
| `VEYRS_OUTBOUND_ALLOW_PRIVATE` | `true` | Let outbound connectors (asset sources, ITSM, Confluence, scanners, AI providers) reach private ranges (RFC 1918, ULA, CGNAT). On-premise deployments need it for a NetBox or Jira on the LAN. Set `false` for a cloud deployment that should only reach public services. Link-local and cloud-metadata addresses (169.254.0.0/16, `fd00:ec2::254`, Alibaba Cloud's metadata address) are refused regardless. See [SECURITY.md](SECURITY.md). |
| `VEYRS_OUTBOUND_ALLOW_LOOPBACK` | `false` | Also let connectors reach loopback (127.0.0.0/8, `::1`). Leave off unless a connector deliberately targets a service on the VEYRS host. |
| `VEYRS_LOCKOUT_EXEMPT_NETWORKS` | *(empty)* | Comma-separated CIDR networks (an office, a jump host) whose sign-ins the **account-wide** lock never refuses. The per-source back-off still applies to them. See "Sign-in lockout" below. |

**Sign-in lockout** (`security/lockout.py`, since 0.41.0). Every wrong password
or second-factor code — at the login form and at `/auth/password`,
`/auth/mfa/disable` and `/auth/mfa/recovery-codes` — is charged twice:

* **per source** (one account seen from one client address): the first 5
  failures are free; each further one makes that address wait 30 s, then 60 s,
  2 min … doubling to 15 min before its next attempt is even checked;
* **per account**: only a source's 5 free failures count, so one address can
  never lock an account. 20 counted failures (at least four addresses) lock it
  for 1 min, doubling per further counted failure up to 1 h, except for
  sources in `VEYRS_LOCKOUT_EXEMPT_NETWORKS`.

A success clears both. A refused attempt is not checked and not counted.
`veyrs unlock --email <account> --reason "…"` lifts both layers. The
per-source counters live in Redis; without Redis every failure counts toward
the account layer.

**Rotating the keys.** `SECRET_KEY` is cheap: change it on every node and restart,
which logs everyone out. `ENCRYPTION_KEY` must never simply be replaced: the old
ciphertext would become undecryptable. Rotate it with `VEYRS_ENCRYPTION_KEY_PREVIOUS`
and `veyrs secrets rekey --apply`, which re-seals every local copy under the new key
([Backup and DR, key rotation](operations/backup-dr.md#key-rotation-and-key-loss)); a
lost key leaves only re-entering the credentials by hand.

### 2.2.1 Secret storage: local Fernet or an external vault

Which columns hold reversible third-party credentials, and in what form, is in
[SECURITY.md §Secrets at rest](SECURITY.md#secrets-at-rest). These settings
decide **where** they live. They are environment-only on purpose: the vault's
own credentials cannot be stored in the database encrypted by the very key the
vault exists to take off the host.

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_SECRET_BACKEND` | `local` | `local`: Fernet in the database, the vault is never contacted. `mirror`: write to the vault **and** keep a local copy; read the vault first, fall back to the copy (a migration step — the copies are still on this host). `vault`: the vault holds the only copy; a read that fails is an error, never an empty credential. |
| `VEYRS_VAULT_ADDR` | *(empty)* | `https://vault.example.com:8200`. HashiCorp Vault or OpenBao. **Must be `https://` in production.** |
| `VEYRS_VAULT_MOUNT` | `veyrs` | A KV **version 2** mount. Values live at `<mount>/data/secrets/<uuid>`, field `value`. One mount (or namespace) per VEYRS installation — `veyrs secrets gc` treats every unreferenced key under `secrets/` as an orphan. |
| `VEYRS_VAULT_AUTH` | `approle` | `approle` \| `token`. |
| `VEYRS_VAULT_ROLE_ID` | *(empty)* | AppRole role-id (an identifier, not a secret). |
| `VEYRS_VAULT_SECRET_ID_FILE` | *(empty)* | Path to a file holding the AppRole secret-id. `0600`, owned by the service account. A world-readable file is **refused**; group-readable logs a warning. |
| `VEYRS_VAULT_TOKEN_FILE` | *(empty)* | With `VEYRS_VAULT_AUTH=token`: path to a file holding a token (typically a vault agent sink). Re-read every 5 minutes, so a rotated token is picked up without a restart. Same permission rule. |
| `VEYRS_VAULT_CA_FILE` | *(empty)* | PEM bundle to verify the vault's certificate, if it is not signed by a public CA. |
| `VEYRS_VAULT_NAMESPACE` | *(empty)* | Sent as `X-Vault-Namespace` (Vault Enterprise / OpenBao namespaces). |
| `VEYRS_VAULT_TIMEOUT` | `5.0` | Seconds per vault request. |

Only the vault **token** is cached, per process, and an AppRole login is
repeated at two thirds of its lease. Credential values are fetched on every use
so the vault's audit log records every read.

The minimum vault policy for the AppRole (`veyrs` mount):

```text
path "veyrs/data/secrets/*"     { capabilities = ["create", "update", "read"] }
path "veyrs/metadata/secrets/*" { capabilities = ["read", "delete"] }   # gc
path "veyrs/metadata/secrets"   { capabilities = ["list"] }             # gc, status
```

Operating it — switching modes, migrating, rolling back, collecting orphans —
is [ADMIN_GUIDE.md §Secret storage](ADMIN_GUIDE.md#secret-storage-local-or-an-external-vault).

### 2.3 Storage

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_DATABASE_URL` | `postgresql+psycopg://veyrs:veyrs@127.0.0.1:5432/veyrs` | The `+psycopg` driver marker is required. Production refuses to boot while the bootstrap password is still in it. |
| `VEYRS_API_DB_ROLE` | *(empty)* | The login role the API and the workers connect as when it does not own the tables; `init-db` and `veyrs api-role --apply` grant it. Its URL is read from `/opt/veyrs/.env.api`. See [hardening](security/hardening.md). |
| `VEYRS_REDIS_URL` | `redis://127.0.0.1:6379/0` | Rate-limit counters, the sign-in lockout's per-source back-off, MFA codes, OIDC and RADIUS flow state and, with the `events` module on, the security-event buffer. **Redis down = `/readyz` 503**, and the rate limiter fails **open**: unreachable at first use, each worker falls back to its own in-process window (roughly N workers × the limit); an error mid-request lets the request through and logs a warning. |
| `VEYRS_DB_POOL_SIZE` | `8` | Connections each API worker keeps open. The ceiling is workers × (`VEYRS_DB_POOL_SIZE` + `VEYRS_DB_MAX_OVERFLOW`): with 4 workers and the defaults, 4 × (8 + 12) = 80, below PostgreSQL's default `max_connections` of 100. Raise the PostgreSQL limit before raising these. |
| `VEYRS_DB_MAX_OVERFLOW` | `12` | Extra short-lived connections a worker may open above the pool under load. See `VEYRS_DB_POOL_SIZE`. |

### 2.4 API surface

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_API_PREFIX` | `/api/v1` | Also where `openapi.json` is served. |
| `VEYRS_CORS_ORIGINS` | *(empty)* | Comma-separated browser origins allowed to call the API **cross-origin**. Empty is right when the console is served from the API's own host (the shipped nginx layout). If the console lives on another origin and this is wrong, every browser call fails with no server-side error. |
| `VEYRS_RATE_LIMIT_PER_MINUTE` | `240` | General budget, per identity. |
| `VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` | `10` | **Separate on purpose**: this is credential-stuffing defence and must bite long before the general limit. Raise it for offices that egress behind one NAT address, where 50 analysts signing in at 09:00 legitimately exceed it. |
| `VEYRS_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Proxies uvicorn believes forwarded headers from (comma-separated). The application itself never reads `X-Forwarded-For`; the caller's address is `request.client.host`. List every proxy in front of the API, otherwise all users are recorded and rate-limited as that proxy. |
| `VEYRS_METRICS_TOKEN` | *(empty)* | Bearer token for `/metrics`. Empty = open in development, **404 in production**. The exposition maps every route template and the build version; it is not public data. |
| `VEYRS_PUBLIC_BASE_URL` | *(empty)* | The console's public URL. Only the daily digest uses it, for its triage link; SLA and workflow notifications carry relative links (`/findings/<id>`, `/tickets/<id>`). **Required and `https://` in production.** |

There is no upload-size setting. The limits are fixed per endpoint: scan-result file imports 128 MB (`POST /integrations/imports`), CMDB exports 64 MB, knowledge-base documents 32 MB, and compliance control-catalogue imports 8 MB. Scanner pulls, agent results and inbound ITSM webhooks have their own fixed limits too, and the shipped nginx vhosts set `client_max_body_size 128m` in front of all of them. See the technical requirements for the full list.

> An unauthenticated `/metrics` request gets **404, not 401** — a probe learns
> nothing about whether the endpoint exists or the token was merely wrong. A
> `allow 198.51.100.0/24` in nginx is *not* the control it looks like when every
> request arrives from a reverse proxy inside that range.

### 2.5 Intelligence feeds

All optional. The platform degrades; it never breaks.

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_NVD_API_KEY` | *(empty)* | Without it NVD allows 5 requests / 30 s, so a large `lastModified` delta legitimately takes hours. This is why the unit has `TimeoutStartSec=infinity`. |
| `VEYRS_NVD_API_URL` | NVD CVE API 2.0 | Override for a mirror. |
| `VEYRS_EPSS_CSV_URL` | EPSS current scores | Gzipped CSV. |
| `VEYRS_KEV_JSON_URL` | CISA KEV feed | |
| `VEYRS_CWE_CATALOG_URL` | MITRE CWE XML (zip) | |
| `VEYRS_FEED_HTTP_TIMEOUT` | `60` | Seconds, per request. |
| `VEYRS_GITHUB_ADVISORY_TOKEN` | *(empty)* | Module `intel_plus`: GitHub token for the advisory source. Without it a run stops at GitHub's 60 requests/hour unauthenticated limit and resumes from its watermark next tick. A token stored from the console (encrypted) is used when this is empty. See [intel-plus](functional/intel-plus.md). |
| `VEYRS_VULNCHECK_API_KEY` | *(empty)* | Module `intel_plus`: VulnCheck API key. Without it (or one stored from the console) the VulnCheck KEV source is reported as *Not configured* and never runs. |
| `VEYRS_EPSS_HISTORY_DAYS` | `365` | Days of daily EPSS snapshots kept in `epss_history`, counted back from the **newest** snapshot, so a stalled feed never erases its own history. A scored day is ~370,000 rows, about 80 MB: 365 days is roughly 30 GB, 90 days about 7 GB. `0` keeps everything. `sync-epss` prunes after each successful ingest. In the Docker stack, set it in `docker/.env`. |
| `VEYRS_RETENTION_AUDIT_DAYS` | `400` | Days `audit_log`, `ai_audit_log` and `auth_events` are kept. A row younger than this is never deleted. `0` keeps everything. Applied by `veyrs prune` (the hourly tick runs it with `--apply`). |
| `VEYRS_RETENTION_TOKENS_DAYS` | `30` | `refresh_tokens` are deleted this many days after they expired or were revoked. `0` keeps everything. |
| `VEYRS_RETENTION_NOTIFICATIONS_DAYS` | `90` | `notifications`: read in-app messages, and delivered or given-up e-mail/webhook rows, older than this. Unread in-app messages and rows still pending are never pruned. `0` keeps everything. |
| `VEYRS_RETENTION_RUNS_DAYS` | `180` | `workflow_runs`, `feed_runs` (the newest run and the newest successful run of every feed are always kept), finished `import_runs` and `asset_source_runs`, and the log lines of finished agent jobs. `0` keeps everything. |
| `VEYRS_RETENTION_JOB_RUNS_DAYS` | `14` | `job_runs`, the history of the optional modules' jobs (`veyrs jobs run-due`, docs/functional/modules.md). `job_state` keeps each job's last outcome regardless. `0` keeps everything. |
| `VEYRS_RETENTION_EVENTS_DAYS` | `730` | `finding_events`, `sla_events` and `risk_score_history`, only for findings that are no longer open. `0` keeps everything. |
| `VEYRS_RETENTION_ARTICLES_DAYS` | `365` | `threat_articles`, by publication date. `0` keeps everything. |
| `VEYRS_TICK_STALE_MINUTES` | `180` | Minutes without a successful hourly tick after which `GET /intel/health` reports `tick.status = stale`. Minimum 10. |
| `VEYRS_NODE_ROLE` | `primary` | What this app node is for. `primary` runs the singletons (scan agent, intelligence tick, digest, module jobs and workers); `secondary` is a failover node that runs the API and the certificate installer only, singletons installed but disabled until it is promoted. Settings → Platform → Diagnostics judges each node's units against it: set it on every node of a pair. |
| `VEYRS_DIAGNOSTICS_CONSOLE_DOCROOT` | `/var/www/veyrs-console` | Where nginx serves the console from on this node; Diagnostics warns when it differs from the checkout (a release deployed without publishing the console). Empty = no check. |

### 2.6 AI gateway

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_AI_ALLOW_EXTERNAL` | `false` | Off by default, and the per-tenant AI policy can only narrow it further. |
| `VEYRS_AI_ALLOW_LOCAL` | `true` | |
| `VEYRS_AI_MAX_DATA_CLASSIFICATION` | `internal` | `public` \| `internal` \| `confidential` \| `restricted`. The ceiling on what may leave the installation. Confidential data cannot reach an external provider under the default policy. |

### 2.7 Notifications (SMTP)

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_SMTP_HOST` | *(empty)* | Empty disables delivery. Notification rows are still written, so nothing is lost when it is configured later. |
| `VEYRS_SMTP_PORT` | `25` | |
| `VEYRS_SMTP_USER` / `VEYRS_SMTP_PASSWORD` | *(empty)* | |
| `VEYRS_SMTP_FROM` | *(empty)* | Sender address. **Required in production when `VEYRS_SMTP_HOST` is set.** |
| `VEYRS_SMTP_STARTTLS` | `true` | |

### 2.8 The agent data plane

`veyrs-agent` reads its **own** environment file — `/etc/veyrs-agent/agent.env`,
`0600`, because the token reaches the data plane:

| Variable | Notes |
|---|---|
| `VEYRS_URL` | Where the agent polls. |
| `VEYRS_AGENT_TOKEN` | Its credential. One per agent; replace it in Settings → Scanning agents. |
| `VEYRS_AGENT_ALLOW` | The target allowlist. **The agent refuses anything outside it** — this is what keeps a scanner from being pointed at a third party. `@console` uses the *Allowed targets* of the console instead (0.126.0). |
| `VEYRS_AGENT_RESOLVERS` | DNS resolvers used for target resolution. |

The scanner on the VEYRS server (0.111.0) is turned on in *Settings → Scanning agents* and
needs none of those. These three are read by the API, and the installers set what is needed:

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_LOCAL_SCANNER` | `false` | The console offers the scanner. `docker/compose.yaml` sets it; a native installation is recognised by its `veyrs-scanner.service`. |
| `VEYRS_LOCAL_SCANNER_DIR` | *(empty)* | Where the API leaves nuclei, the templates and the agent's token for it. Empty = `var/agent/local`. |
| `VEYRS_HOST_ADDRESS` | *(empty)* | The server's own address, reported to SATOM as the source of the scans. `veyrs-setup.sh` writes it on Docker. |

### 2.9 What production refuses to start with

`Settings.assert_production_safe()` runs when the application is created
(`create_app`) with `VEYRS_ENVIRONMENT=production`, and raises on:

* `debug` on
* `secret_key` not set (a per-process random key)
* `database_url` still carrying the `veyrs:veyrs@` bootstrap password
* `public_base_url` unset or not `https://`
* `smtp_host` set without `smtp_from`
* `encryption_key` not set explicitly
* `encryption_key_previous` containing the current `encryption_key`
* `secret_backend` `mirror` or `vault` with an incomplete vault block: no
  `vault_addr`, a non-`https` `vault_addr`, no `vault_role_id` /
  `vault_secret_id_file` (AppRole) or `vault_token_file` (token), or a named
  file that does not exist

At start-up (not at import) the production API also refuses a database role
that bypasses row level security (superuser or `BYPASSRLS`): RLS is the tenant
boundary.

A refusal to boot is the point. Each of these is silent damage otherwise.

### 2.10 Software updates

Read by the API's update check (Administration → Software update) and by the
root `veyrs-updater.service` (same `.env`). Full flow in
[DEPLOYMENT.md](DEPLOYMENT.md#in-product-update-native-installs).

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_UPDATE_URL` | the GitHub "latest release" API of the public repository | **Empty disables every network check** — the setting for an air-gapped installation. A failed check is shown, never raised; a result is cached for an hour, a failure for five minutes. |
| `VEYRS_UPDATE_DOWNLOAD_BASE` | the public release downloads | The updater fetches `<base>/v<X.Y.Z>/<asset>`. A mirror is fine: the signature, not the URL, is what is trusted. |
| `VEYRS_UPDATE_LOCAL_DIR` | *(empty = off)* | A directory the updater installs a release **from** (a USB disk, an NFS share): `<dir>/v<X.Y.Z>/`, `<dir>/veyrs-<X.Y.Z>/` or the files directly in `<dir>/`. Not under `/home` or `/root`, which the API cannot read. |
| `VEYRS_UPDATE_GIT_URL` | *(empty = off)* | (0.43.0) The repository the updater clones the tag `v<X.Y.Z>` from (`https://`, `ssh://` or `file://`). Only here: the console can switch the git method off, never repoint it, because the root updater runs what it fetches. |
| `VEYRS_UPDATE_GIT_TOKEN` | *(empty)* | Token for a private repository, sent as the HTTP Basic password through `GIT_CONFIG_*` (never in the URL, never on a command line). |
| `VEYRS_UPDATE_GIT_CA_FILE` | *(empty)* | CA bundle for a repository served with a private certificate. |
| `VEYRS_UPDATE_GIT_ALLOWED_SIGNERS` | *(empty = the installed `release/allowed_signers`)* | OpenSSH allowed_signers file with the keys that may sign a tag. A tag is installed only if `git verify-tag` (`gpg.format=ssh`) accepts its signature. The only place signers come from: the console cannot set them. |
| `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED` | `false` | `true` installs unsigned tags of the repository pinned with `VEYRS_UPDATE_GIT_URL` (the rule before 0.122). No effect on a repository set in the console, nor when `VEYRS_UPDATE_GIT_ALLOWED_SIGNERS` is set. |
| `VEYRS_UPDATE_UPLOAD_DIR` | `<install>/var/update-uploads` | Where the API stages releases uploaded through the console, one `v<X.Y.Z>/` each. The root updater reads the same setting from `.env`, so both use one directory. Another value must be an **absolute** path (the updater refuses a relative one with a clear message) that the API may write: on a native install add it to `veyrs-api.service` with a drop-in `ReadWritePaths=<dir>` and make it owned by `veyrs`. |
| `VEYRS_UPDATE_SPOOL` | `/var/lib/veyrs/update-requests` | The API only **writes a request** here. `veyrs-updater.path` watches this path — change both together. |
| `VEYRS_UPDATE_STATUS_DIR` | `/var/lib/veyrs/update-status` | One JSON (steps, outcome) and one log per updater run; the updater keeps the last 20 and the console shows the last ten. |
| `VEYRS_UPDATE_PRE_HOOK` | *(empty)* | Absolute path of an executable the updater runs **before** installing, e.g. `/opt/veyrs/scripts/backup.sh`. Root-owned, not group/other-writable, no arguments. |
| `VEYRS_UPDATE_SKIP_BACKUP` | `false` | Without a hook the updater runs `scripts/backup.sh` when the database is on this host or `BACKUP_DSN` is set (in the root-only `/etc/veyrs/backup.env`), and **refuses** otherwise; set this to update without a backup, deliberately. |
| `VEYRS_INSTALL_MODE` | *(detected)* | `git` \| `docker` \| `native`. The container image sets `docker`. A `.git` in the install root always means `git`: that tree is managed by its git deploy and is never self-updated. |

#### Updating from a local copy (no GitHub)

From 0.34.0 the root updater installs a release from three sources. The
request names a source **keyword**, never a path; the updater decides the
directory:

| Source | Where | Typical use |
|---|---|---|
| `release` | `VEYRS_UPDATE_DOWNLOAD_BASE` (GitHub) | a host with Internet |
| `upload` | files uploaded in Administration → Software update, staged in `VEYRS_UPDATE_UPLOAD_DIR` | an operator with the files on a laptop |
| `local` | `VEYRS_UPDATE_LOCAL_DIR` | a USB disk or a share mounted on the host |
| `git` | `VEYRS_UPDATE_GIT_URL` | the tag `v<X.Y.Z>` of a git repository (0.43.0); allowed by *Update method* = *Git repository* or *Both* |

Copy **every** file of the release: `SHA256SUMS`, `SHA256SUMS.sig`,
`veyrs-setup.sh`, `veyrs-<X.Y.Z>-src.tar.gz` and
`veyrs-<X.Y.Z>-wheels-x86_64.tar.gz`. The last one holds the Python packages
of `requirements.txt` as wheels for CPython 3.11, 3.12 and 3.13 on x86_64
Linux. With it the install runs `pip --no-index` and needs no PyPI. A local
or uploaded copy may leave it out only when the release keeps this
installation's Python packages; otherwise the updater refuses and asks for it.
The `release` source downloads it whenever `SHA256SUMS` lists it.

The console checks every local copy with the installation's release key and
shows "verified" before anything can be applied. That check is advisory. The
root updater copies the files into its own `0700` work directory and refuses
links and incomplete copies. It verifies the copy again, and only that
verification counts.

A host still on 0.33.x has no local source. Update it once with the installer:

```bash
sudo bash veyrs-setup.sh --source /media/usb/veyrs-0.34.0-src.tar.gz
# picks up veyrs-0.34.0-wheels-x86_64.tar.gz beside it (or pass --wheels FILE)
```

### 2.11 Installed software and network access

Two read-only pages under Administration, for platform administrators only (the
versions of everything installed, and the internal hosts an installation depends
on, are reconnaissance data):

- **Installed software** (`GET /api/v1/admin/system/software`): the node's OS,
  kernel and Python; PostgreSQL and Redis as the servers report themselves; and
  nginx, `pg_dump`, OpenSSL, OpenSSH (`ssh-keygen` verifies release signatures),
  curl and git. Each shows the version the binary reports and the one the
  package manager records, which is the version an advisory names. Scanner
  versions (nuclei, ZAP) are the ones each registered agent declared: the API
  does not run scanners (nuclei aborts under the API's `MemoryDenyWriteExecute`,
  and the sandbox is not loosened to read a version). It also lists
  every Python package in the API's interpreter, with **direct** (declared in
  `pyproject.toml`) and the pin in `requirements.txt`. A package that differs from
  its pin, is not in the lock, or is pinned but missing counts as **drift**. It
  describes the node that answered; behind the proxy that is the primary.
- **Network access** (`GET /api/v1/admin/system/network`): every destination VEYRS
  contacts, grouped by when (run time, updates, external AI, install time, scan
  agent). Each row has its port, what uses it, whether it is required, the
  `VEYRS_*` setting that moves or disables it, and what to do on a host that
  cannot reach it. Rows are resolved against the live settings (a feed pointed at
  a mirror shows the mirror), followed by this installation's own services
  (database, Redis, mail relay, vault, local AI) and the **enabled** connectors of
  the organization. The list lives in `services/network_requirements.py`;
  `tests/test_phase53_system_inventory.py` fails if a host appears in the shipped
  code without a row there, or if the Download page does not name it.

The console itself loads nothing from the internet (no CDN, web font or
analytics), and a test holds that too.


### 2.12 Two-factor sign-in

Each person turns it on under **My account** (click your name, top right). The
three methods:

| Method | What the person needs | What the installation needs |
|---|---|---|
| Authenticator app (TOTP) | any RFC 6238 app; the QR code is drawn by the server | nothing |
| E-mail code | access to the account's e-mail address | a mail relay: `VEYRS_SMTP_HOST` and its port, user and sender settings |
| Telegram code | to open the bot, press **Start**, and give their chat id | `VEYRS_TELEGRAM_BOT_TOKEN` |

Nothing is enabled until the person types back a code, which is the proof that
the app works or the message arrived. Activation hands out **ten recovery
codes**, once. Each one signs in once, typed where the six-digit code goes.

E-mail and Telegram codes are sent only after the password was verified. They
are six digits, stored hashed in Redis for `VEYRS_MFA_CODE_TTL` seconds, and
work once. Five wrong guesses burn the code, and every wrong guess also counts
against the account's lockout. Sending is limited to one code per 30 s and six
per 15 minutes. If the relay, the bot or Redis cannot be reached, the sign-in
**fails closed**: it never falls back to the password alone.

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_TELEGRAM_BOT_TOKEN` | *(empty)* | From @BotFather. Empty = Telegram codes are not offered. A secret: `.env` stays `0600 root:root` |
| `VEYRS_TELEGRAM_BOT_USERNAME` | *(empty)* | Shown to people enrolling, without the `@` |
| `VEYRS_TELEGRAM_API_URL` | `https://api.telegram.org` | Only for a Bot API proxy |
| `VEYRS_MFA_CODE_TTL` | `300` | Seconds, 60 to 900 |
| `VEYRS_NOTIFY_EMAIL_ENABLED` | `true` | `false` keeps notification e-mail queued (`pending`, attempts untouched) while SMTP still carries sign-in codes. For turning on a relay without releasing an old backlog |
| `VEYRS_NOTIFY_EMAIL_MAX_AGE_HOURS` | `48` | A notification e-mail still queued this long after it was created is marked `expired` instead of sent (0 = no limit). Stops a backlog from reaching people in one burst after a dispatch outage; the in-app copy is unaffected |

Host commands, for the cases the console cannot cover. The installation-wide
pages need a platform administrator: an Organization Administrator or a holder of
the built-in Platform Administrator role in the organization VEYRS was installed
for (both granted from the console since 0.42.2), or an account granted on the
host with `veyrs platform-admin --email <account>`:

```bash
veyrs mfa-test  --method telegram --to <chat id>      # one test message, no account changes
veyrs mfa-setup --email <account> --method telegram --chat-id <id> --recovery-file /root/rc.txt
veyrs mfa-reset --email <account> [--org <slug>] --reason "lost phone and recovery codes"
veyrs unlock    --email <account> [--org <slug>] --reason "kept out by a guessing attack"
```

`mfa-setup` turns the second factor on **for** someone, typically the first
administrator. The proof is the transport accepting the message for that
destination, so a wrong chat id fails before anything changes. The recovery
codes go to a `0600` file, never to the terminal. `mfa-reset` is the last way
back in, and it is audited; it also ends every session of the account.
`unlock` lifts the sign-in lockout (the account lock and every source's
back-off); audited.

**Requiring a second factor** (since 0.41.0) is per organization:
`PUT /api/v1/mfa-policy {"require_mfa": true}` (`settings:admin`). An account
without a factor then signs in with its password into enrolment only (an
access token that reaches nothing but `/auth/mfa/*`, `/auth/me` and logout,
no refresh token); activating a factor returns a normal session. Platform
administrators of that organization are included. The same request may carry
`methods` (any of `totp`, `email`, `telegram`) to limit what people may set up;
at least one method the installation can deliver must stay. An administrator
can also require a factor for one account (`mfa_required` on the user, 0.51.0),
enforced the same way. Single sign-on too (SEC-04): when the organization (or the account) requires a second factor, an SSO sign-in whose ID token reports none in `amr` is treated like a password sign-in: an account without a VEYRS factor gets the enrolment-only token and must enroll (it is not locked out), an enrolled account must also give its VEYRS code (`POST /auth/oidc/exchange` answers 401 `mfa_required`, then accepts the same hand-off once more with `mfa_code`; a wrong code spends it). An `amr` second factor is accepted as is. Such sessions are recorded as `sso_mfa`; an `sso` session without one ends at its next refresh once the organization requires MFA and the account has no factor. `require_mfa_amr`
still refuses an SSO sign-in without an `amr` second factor outright.

### 2.13 RADIUS sign-in (AAA)

Per organization, under **Administration → RADIUS** (`settings:admin`). Order of
checks at sign-in: local password, then the directory (if enabled), then
RADIUS. A platform superuser is never delegated.

| Setting | Notes |
|---|---|
| Servers | up to four `host` or `host:port` (default 1812/udp), tried in order **on timeout only**; a reject is an answer |
| Shared secret | at least 16 characters, encrypted at rest, never returned |
| Timeout / retries | 1-120 s / 0-3. Push approval (FortiToken Mobile, Duo) holds the answer: use 60 s |
| NAS-Identifier | sent in every request (default `veyrs`) |
| Role attribute + map | `Class` or `Filter-Id` value → role slug; empty = roles are managed in VEYRS |

On the RADIUS server, register **every app node** (its source address) as a
client with that secret, and enable Message-Authenticator. VEYRS requires it on
every answer, and FreeRADIUS before 3.2.5 needs
`require_message_authenticator = yes` in the client block to send it. The
accounts must already exist in VEYRS: their username (or e-mail) is the
`User-Name`.

An Access-Challenge becomes `401 {"error":"mfa_required","method":"radius",
"message":…,"radius_challenge":…}`. The client resends `mfa_code` with that
`radius_challenge` (random, 180 s, single use, bound to the account; kept in
Redis). PAP over UDP hides the password with MD5 and the secret only: keep
RADIUS on a management network. RadSec (TLS) is not implemented.

### 2.14 Single sign-on (OpenID Connect)

Per organization, under **Administration → Single sign-on**. Off until
configured. At the identity provider, create a **confidential** OIDC client
(authorization code, PKCE allowed) with:

| At the provider | Value |
|---|---|
| Redirect URI | `https://<console host>/api/v1/auth/oidc/callback` (the console pre-fills it; it must match exactly) |
| Scopes | `openid email profile` (+ the scope that releases the groups claim, if you map groups to roles) |
| Claims | a verified `email`; optionally `groups`; `amr` if you require multi-factor |

Then enter the issuer URL, client id and client secret in VEYRS, press **Check
the provider** (discovery, signing keys, PKCE), and turn it on. People type
their organization and press **Sign in with SSO**. Accounts are matched by
a verified e-mail (`email_verified` must be true; just-in-time creation is
off unless turned on). A platform superuser (`is_superuser`) is never signed in
through SSO and keeps its local password. The provider is the authority for the second factor: VEYRS
does not ask for its own after SSO.

---

## 3. Command-line reference

```bash
cd /opt/veyrs
PYTHONPATH=backend venv/bin/python -m veyrs.cli <command>     # or: python -m veyrs <command>
```

This is what the rest of the documentation abbreviates as `veyrs <command>`. Run it
from the install root: `config.Settings` reads `.env` from the current directory. In
the Docker stack the same commands run as `docker/veyrs-docker.sh cli <command>`.

The schema, feed and reporting commands are idempotent: re-running never duplicates
rows. Two are not, by design: `bootstrap` on an existing account **resets that
account's password** (it prints `user exists, password reset`), and the `--apply` forms of
`secrets` rewrite stored credentials.

### Schema and setup

| Command | Does |
|---|---|
| `init-db` | Creates missing **tables**, reconciles columns, applies RLS policies, seeds built-in roles and the compliance catalogues. Safe — and required — on every deploy. |
| `sync-schema` | Adds columns, single-column indexes and foreign keys present in the models and missing from the database, and widens a `VARCHAR` whose model is now longer or `TEXT`. **Does not create tables**: on a database missing a release's new tables it prints `0 columns … added` and exits 0. See [DATABASE.md §5](DATABASE.md#5-schema-management). |
| `keygen` | Prints a fresh Fernet key for `VEYRS_ENCRYPTION_KEY`. |
| `secrets rekey [--apply] [--org SLUG]` | Re-seals every locally stored credential under the current `VEYRS_ENCRYPTION_KEY` (the second half of a key rotation). Dry run by default. |
| `bootstrap` | Creates the first organization and its administrator. `--org <slug> --name <n> --email <e> [--full-name N] [--locale en\|es\|de\|fr\|it] [--superuser]`. The password comes from `--password` (visible in `ps`), else `VEYRS_BOOTSTRAP_PASSWORD`, else a prompt (at least `VEYRS_PASSWORD_MIN_LENGTH` characters). **On an existing user it resets the password.** `--superuser` makes a new account a platform administrator; `--invoicing-code` is stored on a new organization |
| `platform-admin` | `--email <account> [--org <slug>] [--revoke]`: grants or revokes host-level platform administration (`is_superuser`: the installation-wide pages from any organization). Inside the organization VEYRS was installed for, the Platform Administrator role does the same from the console. Host-only and audited; refuses to revoke the last platform administrator |
| `check` | Self-test: database, Redis, the CVSS engine (three reference vectors) and the built-in role and permission definitions. **Run this first** when something is wrong. |
| `update-git-source` | Prints the git update repository in force (the `.env` pin or the one set in the console) as shell assignments; read by the root updater, not for hand use. |
| `modules list \| is-enabled KEY \| set KEY on\|off \| sync-units [--dry-run]` | The optional modules: their switches and effective state; `is-enabled` exits 0/1 (the `ExecCondition=` of module units); `set` switches one (dependency-checked, audited); `sync-units` starts the units of enabled modules and stops the others (root; what `veyrs-modules-sync.timer` runs). |
| `dedupe rehash \| merge-duplicates \| relink-cves [--org SLUG] [--apply]` | One-off identity migrations: re-key SCA findings stored before 0.41.0, resolve rows that block the `NULLS NOT DISTINCT` unique keys, move findings imported before their CVE was known onto it. Dry run by default. |

### Intelligence

| Command | Does |
|---|---|
| `sync-nvd` | Incremental CVE pull from NVD (by `lastModified`). Since 0.59.0 an installation without the NVD history loads it from 2002 on its next pull, resumably (`services/nvd_backfill.py`); `--full` restarts that load. All four `sync-*` commands take `--full` (ignore the watermark) and `--no-correlate` (ingest only; raise and re-score tenant findings later in one pass), and a second run of the same feed while one is active prints `<feed>: already running in another process; skipped`. |
| `sync-epss` | Refresh EPSS scores; appends to `epss_history`, then trims it to `VEYRS_EPSS_HISTORY_DAYS`. |
| `prune-epss-history` | Trim `epss_history` now. `--days N` overrides the setting for this run, `--dry-run` only counts. Deletes one scored day per transaction. The freed space is reused by PostgreSQL, not returned to the filesystem (that needs `VACUUM FULL`, which locks the table). |
| `sync-kev` | Refresh the CISA KEV catalogue. |
| `sync-cwe` | Refresh the MITRE CWE dictionary. |
| `intel-due` | Prints which feeds have reached their configured interval **right now**. This is what the hourly work of the intel tick consults (host timer and Docker `intel` service alike). `--quiet` prints only the names. |
| `intel-refresh run-requested \| hourly-due \| request [--full-nvd] \| status` | The console's *Refresh all feeds now*: `request` queues one, `run-requested` runs a queued one (the tick does this every minute), `hourly-due` exits 0 when the tick's hourly work is due, `status` prints the state as JSON. |
| `intel-sources list \| due \| sync [--due\|--all\|KEY…] [--no-rescore] \| recompute` | Module `intel_plus`: the health and due state of its sources, a run now (`sync --due` is what the tick runs; it does nothing while the module is off; a successful run re-scores affected findings unless `--no-rescore`), and a re-score with the new intelligence. |
| `sbom osv-import FILE` | `veyrs sbom osv-import FILE`: loads an OSV export (one advisory JSON, JSON Lines, or a zip of advisory files such as the per-ecosystem `all.zip` from osv.dev) into the installation-wide OSV store the SBOM module matches components against. Idempotent (an advisory is replaced by its newer copy). Needed only for offline installations; online matching is a per-tenant SBOM setting, off by default ([sbom](functional/sbom.md)). |

### Operations

| Command | Does |
|---|---|
| `recompute-risk` | Re-runs the risk engine. `--org <slug>` to scope it. Run it after changing a risk profile. |
| `reassign-findings` | One-off after upgrading to 0.77.0: open findings whose team came from their asset (or that have none) take the asset's current team/owner. Since 0.77.0 this happens on its own whenever an asset's team or owner changes. `--org <slug>`, `--apply` (dry run by default). |
| `run-sla` | Evaluates SLA state and fires escalations. Already called by `sync-intel.sh`. |
| `recompute-escalation` | One-off after upgrading to 0.41.0: re-derives every open finding's escalation level from its SLA deadline (levels were counted from detection before). `--org <slug>`, `--apply` (dry run by default), `--notify` (also send the level notice for findings left above level 0; silent otherwise). |
| `asset-sources sync-due` | Syncs every enabled asset source whose own interval elapsed (0.106.0; *Sync automatically* in the source form). Called by `sync-intel.sh` before the feeds; a source that cannot be read is recorded in its log and does not fail the tick. |
| `connectors sync-due` | Reads every enabled scanner connector (its allowed scans) and ITSM connector (the status of its tickets) whose own interval elapsed (0.107.0; *Sync automatically*). Called by `sync-intel.sh` before `run-sla`; a failure is recorded on the connector and does not fail the tick. |
| `maintenance` | The tick's housekeeping, run by `sync-intel.sh` after `run-sla`: dispatches queued notifications (e-mail is held while `VEYRS_SMTP_HOST` is empty or `VEYRS_NOTIFY_EMAIL_ENABLED=false`), reaps expired agent leases and marks silent agents offline, expires risk acceptances, moves findings onto CVEs that arrived after they were imported (`relink-cves`), prunes by the retention settings, closes what is still open on deleted assets (`retire-assets`, 0.108.0), and opens the missing automatic tickets (`auto-tickets`, 0.108.0; only while the policy is on; `intel-refresh run-requested` runs it too since 0.112.0). Exits 1 if any step failed. |
| `tick start` / `tick finish --status N` | Record the start and result of the hourly tick (printed: minutes since the last success). Read by `GET /intel/health` as `tick`. Called by `sync-intel.sh`; not for hand use. |
| `prune` | Deletes rows past the retention settings above. **Dry run by default**; `--apply` deletes (the tick does), `--table <name>` limits it (repeatable). Deletes in batches of 5,000 rows, one transaction each. |
| `seed-defaults` | `--org <slug> [--apply]`: adds the built-in SLA policies, escalation ladder and risk profiles a tenant is missing. Never edits an existing row; dry run by default. `bootstrap` already does this for a new organization. |
| `digest` | Queues and delivers the daily digest for every organization whose configured hour this is. `--dry-run` builds every recipient's digest and sends nothing; `--force` ignores the enabled flag and the hour. |
| `group-tickets` | `[--org SLUG] [--backfill] [--apply]`: puts finding tickets under one parent per vulnerability and team; `--backfill` also tickets every finding the auto-ticket policy covers. Dry run by default. |
| `unlock` | `--email <account> [--org SLUG] --reason TEXT`: lifts the sign-in lockout of an account (the account lock and every source's back-off), audited `user.unlock_by_operator`. An address that exists in several organizations without `--org` prints the candidate slugs and exits 2 (like `mfa-reset`), never a traceback. The only way to unlock at once: no console action or API route does it. |
| `jobs run-due \| list \| run NAME [--force]` | The optional modules' jobs: `run-due` is what `veyrs-jobs.timer` runs every 60 s on the primary node (a per-job advisory lock records a job a second node reaches as `skipped` instead of running it twice); `list` shows each job's module, interval and last run. |
| `diagnose [collect\|report] [--org SLUG]` | `collect` writes this node's report for Settings → Platform → Diagnostics (what `veyrs-diagnose.timer` runs); `report` (default) prints every check with its severity and fix. |
| `tls-sync [--tls-dir DIR] [--container]` | Installs the web certificate chosen in the console on this node (default directory `/etc/veyrs/tls`), tests nginx and reloads it (root; `veyrs-tls-sync.timer`, or the Docker `tls` service with `--container`). |
| `ingest-syslog`, `ingest-worker`, `soar-worker`, `sentinel-responder` | The long-running or ticking processes of the optional modules `events`, `soar` and `sentinel`, started by their units while the module is on; not for hand use. |
| `import-inventory` | `--file F --org SLUG [--source LABEL] [--replace] [--no-correlate]`: loads assets and their installed software from a JSON file (`{"hosts": [...]}`), commits per host and raises findings unless `--no-correlate`. `--source` is the detected-by label (default `cmdb`); `--replace` drops what that source no longer lists. For a one-off; recurring inventory belongs in Administration → Asset sources. |
| `secrets status` | `veyrs secrets status`: the secret backend, whether the vault answers, is unsealed and accepts our credentials, and how many stored credentials of every organization are `local` / `mirror` / `vault` / `empty`, per column. Exit 1 if the configured vault is unusable or a stored value has an unrecognised form. |
| `secrets migrate` | `veyrs secrets migrate --to local\|mirror\|vault [--apply] [--org SLUG]`: re-stores every registered credential in the target form. **Dry run by default** (values are read, nothing is written). A row that cannot be read is reported and left as it was — never blanked. Moving to `local` pulls the values back out of the vault. |
| `secrets gc` | `veyrs secrets gc [--apply] [--min-age-minutes 60]`: lists vault entries under the mount that no row references (a replaced credential leaves one behind) and, with `--apply`, deletes them. Also reports rows whose vault entry is missing. |

Wrapper scripts, which is what the timers run:

```text
scripts/sync-intel.sh     every minute: a queued console refresh; hourly: asset-sources sync-due → intel-due → the due feeds → intel-sources → connectors sync-due → run-sla → maintenance, each step isolated
scripts/send-digest.sh    one digest tick
scripts/backup.sh         database + secrets + documents
scripts/restore.sh        the tested counterpart
scripts/verify-release.sh check a release directory: SHA256SUMS.sig, then every SHA-256
scripts/veyrs-updater.sh  the root half of the in-product update (veyrs-updater.service)
scripts/test.sh           the test suite (NEVER bare pytest — see §7)
scripts/gen-schema-doc.py regenerate docs/DATABASE_SCHEMA.md
```

---

## 4. Surfaces

| Surface | Path | Auth | Notes |
|---|---|---|---|
| API | `/api/v1/*` | `Authorization: Bearer <jwt>` or `X-API-Key: veyrs_…` | Every endpoint authorizes server-side. |
| OpenAPI schema | `/api/v1/openapi.json` | none | **Disabled in production** unless `VEYRS_EXPOSE_OPENAPI=true`. |
| Swagger / ReDoc | `/docs`, `/redoc` | none | Same rule as the schema. |
| Liveness | `/healthz` | none | `{status, app, version}`. Cheap; no I/O. |
| Readiness | `/readyz` | none | Checks PostgreSQL **and** Redis; `503` + `{"status":"degraded"}` if either is down. This is the probe a load balancer should use. |
| Metrics | `/metrics` | Bearer `VEYRS_METRICS_TOKEN` | Prometheus exposition. 404 when unauthenticated. Not proxied by nginx or the Docker console: scrape `127.0.0.1:8000/metrics` on the node ([Monitoring](operations/monitoring.md#metrics)). |
| Console | `/` (static) | the API's own session | A static bundle; nginx serves it, the API never does. |

Functional modules, and where each is administered:

| Module | API tag | Administered in |
|---|---|---|
| Assets and inventory | `assets`, `asset sources` | Administration → Asset sources ([ADMIN_GUIDE](ADMIN_GUIDE.md)) |
| Vulnerabilities and findings | `vulnerability management`, `threat intelligence` | Settings → Threat intel feeds → Schedule |
| Scanners and imports | `agents`, `integrations` | Settings → Vulnerability scanner and Data sources; Administration → Scanning |
| Remediation | `ticketing`, `integrations` | Administration → Ticketing (internal queue **or** an ITSM connector) |
| Risk register | `risk register` | Administration → Risk register (on/off per tenant) |
| SLA and escalation | `policies` | SLA & Policies |
| Compliance | `compliance` | Compliance |
| Knowledge base and publishing | `intelligence & knowledge` | Settings → Data sources → Documentation (Confluence) |
| AI gateway | `ai` | Settings → AI providers & policy |
| Reporting | `dashboards & reports` | Reporting |
| Identity | `authentication`, `administration` | Administration → Users / Teams / Import teams |

---

## 5. Routine operation

| Task | The one procedure |
|---|---|
| Deploy a release (`init-db`, never `sync-schema`; refresh the console copy; check `/healthz` reports the new version) | [Upgrade and rollback](operations/upgrade-rollback.md) |
| Restart a service and wait for it | [Upgrade and rollback, restart procedures](operations/upgrade-rollback.md#restart-procedures) |
| Read the logs (journald, JSON, correlation id) | [Monitoring, logs](operations/monitoring.md#logs) |
| Requeue abandoned scan leases (`reap-agents`, `POST /api/v1/agents/maintenance/reap`) | [Monitoring, agents and scans](operations/monitoring.md#agents-and-scans) |
| Back up (`scripts/backup.sh`, as a role that bypasses RLS; the archive holds the keys) and restore | [Backup and DR](operations/backup-dr.md) |

---

## 6. Troubleshooting

Start with `veyrs check`: it self-tests configuration, storage and the engines in that
order, and names the layer that failed. Every known symptom, with its diagnosis and fix,
is in the [Troubleshooting manual](troubleshooting/README.md#symptom-index).

---

## 7. Tests

`./scripts/test.sh`, never bare `pytest`; the test tooling comes from `requirements-dev.txt`
(not in the production lock since 0.93.0). How the runner protects production and which
documentation guards run: [Release, tests](operations/release.md#tests). One guard concerns
this file: every field of `config.Settings` must appear in §2 and every CLI command in §3
(`tests/test_docs_are_current.py`), and a variable documented here that the code does not
read fails the mirror test.

---

## 8. Security posture in one page

The security model (tenant isolation, authorization, credentials at rest, the AI gateway,
the agent allowlist, the append-only trails) is summarised in [Security](SECURITY.md) and
the threats in [Threat model](THREAT_MODEL.md).
