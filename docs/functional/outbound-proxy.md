---
title: Outbound proxy
purpose: Document the HTTP or HTTPS proxy VEYRS uses to reach the Internet, set in the console, and how every outbound client applies it.
scope: backend/veyrs/services/outbound_proxy.py, backend/veyrs/api/v1/outbound_proxy.py and the outbound clients that use them. SMTP, LDAP and RADIUS are not HTTP and are not proxied.
version: 0.117.1
verified: 2026-12-23
status: Verified
sources: [backend/veyrs/services/outbound_proxy.py, backend/veyrs/api/v1/outbound_proxy.py, backend/veyrs/api/v1/updates.py, backend/veyrs/security/platform.py, backend/veyrs/services/intel_schedule.py, backend/veyrs/features/intel_plus/sources.py, backend/veyrs/features/secrets_exposure/fetch.py, frontend/console/app.js, tests/test_outbound_proxy.py]
related: [functional/trust-store.md, functional/administration-platform.md, functional/intel-plus.md, functional/updates.md]
---

# Outbound proxy

Console: Settings → Platform → **Outbound proxy** (`#/admin?tab=proxy`, `adminOutboundProxy` in `frontend/console/app.js`). Platform administrators only: the routes depend on `platform_admin` (`backend/veyrs/api/v1/updates.py:30`), which accepts an account with `is_superuser` or one holding `platform:admin` in the home organization (`is_platform_admin`, `backend/veyrs/security/platform.py:67`); API keys never qualify.

## Why it exists

Many corporate networks block direct traffic to the Internet and allow it only through an explicit proxy. Before 0.58.0 VEYRS had no proxy setting of its own:

- on a **Docker** install the containers see only the variables the compose file passes, so a proxy exported on the host (`HTTPS_PROXY`, `~/.curlrc`) never reached the `intel` worker. The feeds failed with `Network is unreachable` or `timed out` while `curl` on the same host worked;
- the `NO_PROXY` handling of httpx understands host names, domain suffixes and single addresses, but **not CIDR ranges**, so "keep 10.0.0.0/8 direct" could not be expressed.

The setting now lives in the database (`installation_settings["outbound_proxy"]`), like the trust store: every API worker and every worker container reads it, a change applies within 30 seconds, nothing is edited on the host and nothing restarts.

## Rules

Each request is decided on its own (`RoutingTransport`), and a redirect is decided again:

1. **Proxy off** → VEYRS adds nothing. A proxy defined in the process environment still applies exactly as before.
2. **Host in the bypass list** → direct. An entry is an exact host name, a domain (`example.com` or `.example.com`, covering its subdomains), an IP address or a CIDR range.
3. **"Always reach private addresses directly"** (on by default) → loopback, RFC 1918, carrier-grade NAT (100.64.0.0/10), link-local, IPv6 unique-local and single-label names (`postgres`, `redis`, an intranet short name) are direct. `localhost` and `*.localhost` are always direct, whatever this switch says (`bypasses`, `backend/veyrs/services/outbound_proxy.py:175`).
4. Everything else goes **through the proxy**.

Direct means without any proxy: since 0.117.0 a host of rules 2 and 3 also ignores `HTTPS_PROXY` in the environment. An AI provider with *Connect without the outbound proxy* (or *Sign in without the outbound proxy*, for its token URL) is direct whatever these rules say ([Providers](ai.md#providers)).

No DNS lookup is made: an internal system with a public-looking name goes through the proxy unless its domain is listed. A corporate proxy that cannot reach it often answers 504 with a web page of its own.

Validation (`normalise_url`, `normalise_bypass`, `services/outbound_proxy.py:88-140`): the address must be `http://` or `https://` with a host and a port and no path (SOCKS is refused, a scheme-less value gets `http://`), credentials in the address are refused, the bypass list takes at most 200 entries, `*` is refused (switch the proxy off instead) and `*.example.com` is stored as `.example.com`. A refused value answers 422 with the reason.

While the proxy is on, it wins over `HTTPS_PROXY` / `NO_PROXY` in the environment for every client VEYRS builds, so the console shows the one rule in force. The page warns when the node also has proxy variables in its environment.

## What goes through it

Every HTTP client in the backend: the intelligence feeds (CWE, NVD, EPSS, CISA KEV and the intel-plus sources), the update check, scanner and CMDB connectors, ITSM and Confluence, cloud and identity collectors, threat-intelligence platforms, SBOM registries and OSV, business-service metrics, XDR, Sentinel peers, WAF devices and metrics endpoints, secrets-exposure repository fetches, the ClickHouse event store, the secret vault, AI providers and their token endpoints, OIDC discovery and token exchange, and Telegram. A `httpx.Client` gets `client_kwargs` (a `RoutingTransport` while the proxy is on), a one-shot call to an administrator-supplied address uses `guarded_client`, and one to a fixed address gets `call_kwargs`. Since 0.93.0 the clients that `net_guard.check_url` an administrator-supplied address pass `client_kwargs(..., guard=True)`: their **direct** connections (proxy off, or a bypassed host) go through `net_guard.guarded_transport`, which connects to the address judged at connect time, so a name cannot resolve to a public address at the check and to an internal one at the connection (DNS rebinding; `services/outbound_proxy.py:267-280`, the security analysis is SEC-16 in [SECURITY.md](../SECURITY.md)). A request sent through the proxy is resolved by the proxy, not pinned. A static guard (`test_every_module_that_opens_an_http_connection_goes_through_outbound_proxy`, `tests/test_outbound_proxy.py:280`) fails any module that calls `httpx` without referencing `outbound_proxy`. The setting is read through a 30-second cache (`RESOLVE_TTL_S`); a setting that cannot be read means "no proxy from here" and is not cached (`current`, `services/outbound_proxy.py:219`).

Not proxied: SMTP, LDAP and RADIUS (not HTTP), the TLS probe of the trust store page (a raw TLS connection), the scanner agent (a separate program with its own environment), the `git clone` of a secrets-exposure repository in git mode (it runs with an environment that carries no proxy variables, `backend/veyrs/features/secrets_exposure/fetch.py:113-115`; the archive mode goes through the proxy), and image pulls by the Docker daemon (configure the daemon).

## Credentials

User name and password are optional. The password is sealed locally whatever the secret-storage mode (`secrets.seal_as(pw, "local")`: a vault-held value would itself need an outbound call through this proxy), is never returned by the API (`has_password` only) and never written to the audit trail (`changes.password` is `set` or `cleared`). In the API an omitted password keeps the stored one and an empty string removes it; a password without a user name is refused, and a stored password is kept only while a user name is set (`candidate`, `services/outbound_proxy.py:344-370`). The console sends the password only when the field is filled, so leaving it empty keeps the stored one; "Remove the stored password" sends the empty string.

A proxy that inspects TLS re-signs every site with its own CA: import that CA in the [trust store](trust-store.md), or every HTTPS feed fails with a certificate error.

## API

| Method | Path | What |
|---|---|---|
| GET | `/api/v1/admin/outbound-proxy` | The setting, without the password (`has_password`), plus `updated_at`/`updated_by`, `refresh_seconds` (30), the proxy variables present in the environment (`environment_proxy`) and the default test address |
| PUT | `/api/v1/admin/outbound-proxy` | Set, change or switch off. Audited as `outbound_proxy.update` (changed fields only, never the password) |
| POST | `/api/v1/admin/outbound-proxy/test` | Fetch an address from this node through the saved setting (read without the cache), or through the unsaved form in `settings`; an empty address fetches the EPSS feed file. Audited as `outbound_proxy.test` (address, route, reachable, status) |

The test makes one `GET` with a 15-second timeout and no redirect following, and reports the route (proxy or direct), the HTTP status, the time and a plain-language error (`test`, `services/outbound_proxy.py:397`). Any HTTP answer, even 403 or a redirect, proves the path works; 407 means the proxy wants credentials and is reported as not reachable.

## After switching it on

The core feeds (CWE, NVD, EPSS, KEV) are retried on the next hourly tick: a failed run does not reset a feed's clock, so the feed stays due (`last_run`, `backend/veyrs/services/intel_schedule.py:99`). An intel-plus source that failed backs off across runs, 60 minutes after the first failure and doubling, never longer than its interval (`backend/veyrs/features/intel_plus/sources.py:279-286`); to fetch them at once, run `veyrs intel-sources sync --all` (Docker: `veyrs-docker cli intel-sources sync --all`).
