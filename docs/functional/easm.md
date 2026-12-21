---
title: External attack surface (EASM)
purpose: Describe the EASM module - authorized scopes, discovery from the scan agent, correlation with the asset register, exposure history, change alerts and the internet-exposure priority factor.
scope: The optional module `easm` (feature package backend/veyrs/features/easm, API tag "EASM" under /easm, three jobs) and the agent-side engine integrations/veyrs-agent/veyrs_easm.py.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/easm/__init__.py, backend/veyrs/features/easm/models.py, backend/veyrs/features/easm/service.py, backend/veyrs/features/easm/api.py, backend/veyrs/features/easm/parser.py, backend/veyrs/features/easm/hooks.py, backend/veyrs/features/easm/jobs.py, integrations/veyrs-agent/veyrs_easm.py, integrations/veyrs-agent/veyrs_agent.py, backend/veyrs/services/agents.py, frontend/console/modules/easm.js, tests/test_mod_easm_engine.py, tests/test_mod_easm_api.py]
related: [functional/attack-paths.md, functional/business-services.md, functional/agents.md]
---

# External attack surface (EASM)

The `easm` module (name "External attack surface", domain "Exposure
Management", **off by default**, depends on `agents`;
`features/easm/__init__.py:13-40`) discovers what the internet sees of the
organization and keeps that inventory current.
Switched off, `/easm` answers 404 `module_disabled`, no discovery job is
queued, the three jobs stop and the `exposure` provider factor disappears from
finding scores. Discovered inventory stays in the database.

## The authorization boundary comes first

Nothing is probed outside an **authorized scope**:

| Scope kind | Value | How it becomes authorized |
|---|---|---|
| `domain` | a root domain (`example.com`) | DNS TXT record `veyrs-verify=<token>` at the root, observed by an agent (`POST /easm/scopes/{id}/verify`), re-checked on every run; or attestation |
| `cidr` | a network, at most a /16 | attestation |
| `asn` | `AS64500` plus the announced prefixes the organization lists | attestation |

An **attestation** (`POST /easm/scopes/{id}/attest`, `easm:admin`) needs a
justification of at least 20 characters and an expiry (at most
`max_attestation_days`, default 365); it is audited (`easm.scope.attest`) and
lapses automatically at expiry (`easm.scope.lapsed`). A domain whose TXT
record disappears is lapsed by the next run and a `verification_lost` change
is raised. Revoked or lapsed scopes are never queued.

Enforcement happens in three places:

1. **Planning** (`service.queue_run`): only an authorized scope is queued, and
   only on an agent whose allowlist covers the WHOLE scope (`*.<domain>` and
   the domain, or a supernet of every CIDR). The `verify` profile is the only
   one allowed for a pending domain: it reads one TXT record through the
   agent's resolver and connects to nothing.
2. **The engine and the agent** (`veyrs_easm.ScopeGuard`, `Net`): every DNS
   query, connection and HTTP request goes through one choke point that checks
   the server scope AND the agent operator's local allowlist
   (`VEYRS_AGENT_ALLOW`). Names are never widened by DNS (a CNAME to a third
   party is not in scope). A resolved address is probed only when it is
   public (globally routable) and resolved from an in-scope name, or when it
   lies in an authorized CIDR; a public name resolving to a private, loopback,
   link-local or reserved address is recorded as a finding and never probed.
   Exclusions (names, globs, networks) win. Refused probes are counted and
   returned (`refused`).
3. **Intake** (`service.handle_result`): every host, address, service,
   certificate, storage name and finding in the agent's result is re-checked
   against the scope row stored on the SERVER; anything outside is dropped and
   counted (`easm_runs.dropped_out_of_scope`). Findings reach the importer only
   in the scope-checked `veyrs-easm-findings` form; the `easm` parser refuses
   raw engine output, so a crashing handler fails the job instead of importing
   unchecked findings.

## Discovery (agent built-in tool `easm`)

`integrations/veyrs-agent/veyrs_easm.py` is a second standard-library file
beside `veyrs_agent.py`. The agent declares the built-in tool `easm` (parser
`easm`, profiles `verify`, `discover`, `services`, `cloud`, `full`) only when
the file is importable; an operator still has to enable the tool on the agent
(`PATCH /agents/{id}/tools/easm`). The server sends `{tool, target, profile,
params}` as for every tool; the engine clamps every knob
(`integrations/veyrs-agent/veyrs_easm.py:180-185`):

| Knob | Range | Default |
|---|---|---|
| `qps` (per target address) | 0.2-50 | 5 |
| `max_qps` (overall) | 1-200 | 50 |
| `concurrency` | 1-32 | 8 |
| `max_hosts` | 1-2000 | 256 |
| `max_connects` | 10-100000 | 20000 |
| `timeout` (s) | 0.5-15 | 4 |
| `ports_profile` / `ports` | `top` (52 ports), `web`, `minimal` / up to 64 explicit ports | `top` |
| `http_paths` | `light` (/, /favicon.ico) or `admin` (+6 fixed login paths) | `admin` |

What a run does:

- **Subdomains**: Certificate Transparency (`crt.sh` JSON; overridable only by
  the agent operator with `VEYRS_EASM_CT_URL`), a built-in wordlist of 71
  labels (wildcard-aware), and the records A/AAAA/CNAME/MX/NS/TXT/CAA through
  a minimal RFC 1035 client (UDP, TCP on truncation) against the operator's
  resolvers (`/etc/veyrs-agent/resolvers.txt`, else `/etc/resolv.conf`).
- **Public addresses** and **ports**: TCP connect on the port list.
- **Services**: banner (SSH, FTP, SMTP, POP3, IMAP, Telnet, MySQL greeting),
  TLS handshake with ALPN, HTTP GET, and a protocol hello where it is safe:
  Redis `PING`, MongoDB `hello`, PostgreSQL `SSLRequest`, RDP X.224
  connection request, SMB2 negotiate, memcached `version`, Elasticsearch,
  Docker `/version`, CouchDB. No credential is ever tried; SNMP is not probed
  (its only handshake is a community-string guess).
- **Technology fingerprints**: 41 built-in signatures over response headers,
  cookies, `<title>`, the `generator` meta tag, body markers and the favicon
  hash (MurmurHash3 of the base64 favicon, the convention used by internet
  search engines). The three favicon hashes shipped (Jenkins, Grafana,
  FortiGate) are community-published values; a favicon-only match is reported
  with confidence `low` and never raises an admin-interface finding alone.
- **Admin interfaces**: Fortinet (FortiGate/FortiWeb), Proxmox VE,
  phpMyAdmin, Jenkins, Grafana, Kibana, pfSense, OPNsense, MikroTik, UniFi,
  Webmin, cPanel, Tomcat Manager, OWA, Citrix, Ivanti/Pulse, vSphere,
  Synology, GitLab, Gitea, router basic-auth realms.
- **TLS certificates**: parsed from DER without a dependency: subject,
  issuer, SAN (names and addresses), validity, key type and size, signature
  algorithm (MD5/SHA-1 flagged weak), self-signed, name match, chain trust.
- **Misconfigurations**: directory listing, default web pages, exposed
  databases/remote access, expired/expiring/self-signed/weak certificates,
  internal addresses in public DNS.
- **Cloud storage hints**: names derived from the domain labels
  (`label`, `label-backup`, ...), filtered by the scope's naming patterns
  (default `label`, `label-*`, `label*`), checked with one HEAD request each
  against S3, Azure Blob and GCS endpoints (at most 60). 200 = public,
  400/401/403/409 = exists.

Result checks (`check_id`) imported as findings, scanner `easm`, dedupe
registry `UNIQUE_ID_OR_HASH(plugin_id, asset, port)` with the tool id
`easm:<check>:<host>:<port>`: `easm-exposed-<kind>`, `easm-admin-interface`,
`easm-directory-listing`, `easm-default-page`, `easm-tls-expired`,
`easm-tls-expiring`, `easm-tls-weak-signature`, `easm-tls-weak-key`,
`easm-tls-self-signed`, `easm-tls-name-mismatch`,
`easm-dns-private-address`, `easm-cloud-public-bucket` (artifact
`<provider>:<name>`, `host_is_artifact`). As with every import, a finding is
attached only to an asset that exists; unknown hosts are visible in the EASM
inventory and can be promoted.

## Inventory, correlation, history, changes

Tables (all tenant, RLS): `easm_scopes`, `easm_runs`, `easm_hosts`
(domain/ip/bucket), `easm_services`, `easm_certificates`,
`easm_observations` (what each run saw per host), `easm_changes`,
`easm_settings`.

Correlation per host: exact FQDN/hostname, short hostname, then IP, then
certificate SAN, against assets including retired ones:
**known** (an active asset), **forgotten** (only a retired/deleted/
decommissioned asset matches, but it still answers), **unknown** (no match).
`POST /easm/hosts/{id}/promote` creates an internet-exposed asset (source
`easm`); `POST /easm/hosts/{id}/link` links or unlinks by hand.

The first completed run of a scope is the baseline (no change flood). Later
runs record: `new_subdomain`, `new_address`, `address_changed`,
`host_returned`, `host_gone`, `new_port`, `port_closed`, `new_service`,
`cert_changed`, `admin_ui`, `exposed_service`, `unknown_asset`,
`forgotten_asset`, `bucket_public`, `verification_lost`; the
`easm.cert_expiry` job adds `cert_expiring` at each threshold (default 30,
14, 7 days, once per threshold) and `cert_expired`. Changes at or above
`alert_min_severity` (default medium) call the detection contract
`raise_alert(source_kind="easm", dedupe_key="easm:<kind>:<target>")` when
`detection` is on, and add an RBA observation (`source_kind="external"`,
entity host or ip) when `events` is on.

## Priority factor `exposure` (internet exposure)

For findings on assets EASM verified as reachable (a service answered from
outside within `reachable_window_days`, default 30): `+15` points, confidence
`confirmed`, when the finding's port is one EASM saw open; `+8`, `observed`,
otherwise. Both values are settings (`exposure_points_confirmed`,
`exposure_points_observed`, 0-50; defaults at `features/easm/service.py:54-60`). Evidence names the hosts, ports and last observation.

The provider is registered under the engine's built-in factor name `exposure`
(the asset's declared internet exposure), so it is counted once: it adds only
the points that exceed what the declared exposure already contributes. An
asset declared internal that EASM sees answering from outside gets the full
bonus; one already declared internet-facing gets only the difference.

## API (`/easm`, tag "EASM")

| Route | Permission |
|---|---|
| `GET /overview`, `GET /scopes`, `GET /scopes/{id}`, `GET /runs`, `GET /hosts`, `GET /hosts/{id}`, `GET /services`, `GET /certificates`, `GET /changes`, `GET /settings` | `easm:read` |
| `POST /scopes/{id}/run`, `POST /hosts/{id}/promote` (also `asset:write`), `POST /hosts/{id}/link`, `POST /changes/{id}/acknowledge` | `easm:write` |
| `POST /scopes`, `PATCH /scopes/{id}`, `POST /scopes/{id}/verify`, `POST /scopes/{id}/attest`, `POST /scopes/{id}/revoke`, `PUT /settings` | `easm:admin` |
| `DELETE /scopes/{id}` | `easm:delete` |

Team-restricted principals are refused (`EASM` is in `REFUSED_TAGS`).

## Jobs

`easm.schedule` (300 s: lapse expired attestations, mark runs whose job ended
without a result, queue due scopes), `easm.cert_expiry` (3600 s),
`easm.retention` (daily, `retention_days` default 180).

## Console

`frontend/console/modules/easm.js`: Exposure management → External attack
surface (KPIs; hosts, services, certificates and changes tabs; host page with
history, promote and link) and Settings → Exposure management → EASM scopes
(verification record to publish, attestation, schedule and rate options,
agent coverage per scope, recent runs, settings) (`registerModule`,
`frontend/console/modules/easm.js:426-433`). Both pages carry the 0.91.0 ⓘ
*About this section* help (`PAGE_HELP` keys `easm`, `easm-scopes`). The console
calls every `/easm` route except `GET /scopes/{id}` (it reads the scope list),
which is API only.

## Network

The agent reaches `crt.sh` and the cloud storage endpoints (row
`agent-easm-passive` in Administration → Network access) and, for probes,
only the targets inside the scope.
