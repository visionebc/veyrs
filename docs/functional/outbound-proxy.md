---
title: Outbound proxy
purpose: Document the HTTP or HTTPS proxy VEYRS uses to reach the Internet, set in the console, and how every outbound client applies it.
scope: backend/veyrs/services/outbound_proxy.py, backend/veyrs/api/v1/outbound_proxy.py and the outbound clients that use them. SMTP, LDAP and RADIUS are not HTTP and are not proxied.
version: 0.58.0
verified: 2026-12-16
status: Implemented
sources: [backend/veyrs/services/outbound_proxy.py, backend/veyrs/api/v1/outbound_proxy.py, tests/test_outbound_proxy.py]
related: [functional/trust-store.md, functional/administration-platform.md, functional/intel-plus.md, functional/updates.md]
---

# Outbound proxy

Console: Settings → Administration → Platform → **Outbound proxy** (`#/admin?tab=proxy`). Platform administrators only.

## Why it exists

Many corporate networks block direct traffic to the Internet and allow it only through an explicit proxy. Before 0.58.0 VEYRS had no proxy setting of its own:

- on a **Docker** install the containers see only the variables the compose file passes, so a proxy exported on the host (`HTTPS_PROXY`, `~/.curlrc`) never reached the `intel` worker. The feeds failed with `Network is unreachable` or `timed out` while `curl` on the same host worked;
- the `NO_PROXY` handling of httpx understands host names, domain suffixes and single addresses, but **not CIDR ranges**, so "keep 10.0.0.0/8 direct" could not be expressed.

The setting now lives in the database (`installation_settings["outbound_proxy"]`), like the trust store: every API worker and every worker container reads it, a change applies within 30 seconds, nothing is edited on the host and nothing restarts.

## Rules

Each request is decided on its own (`RoutingTransport`), and a redirect is decided again:

1. **Proxy off** → VEYRS adds nothing. A proxy defined in the process environment still applies exactly as before.
2. **Host in the bypass list** → direct. An entry is an exact host name, a domain (`example.com` or `.example.com`, covering its subdomains), an IP address or a CIDR range.
3. **"Always reach private addresses directly"** (on by default) → loopback, RFC 1918, carrier-grade NAT (100.64.0.0/10), link-local, IPv6 unique-local and single-label names (`postgres`, `redis`, an intranet short name) are direct.
4. Everything else goes **through the proxy**.

No DNS lookup is made: an internal system with a public-looking name goes through the proxy unless its domain is listed.

While the proxy is on, it wins over `HTTPS_PROXY` / `NO_PROXY` in the environment for every client VEYRS builds, so the console shows the one rule in force. The page warns when the node also has proxy variables in its environment.

## What goes through it

Every HTTP client in the backend: the intelligence feeds (CWE, NVD, EPSS, CISA KEV and the intel-plus sources), the update check, scanner and CMDB connectors, ITSM and Confluence, cloud and identity collectors, threat-intelligence platforms, SBOM registries and OSV, business-service metrics, XDR, Sentinel peers, the secret vault, AI providers and their token endpoints, OIDC discovery and token exchange, and Telegram. A static guard (`test_every_module_that_opens_an_http_connection_goes_through_outbound_proxy`) fails any new module that opens an HTTP connection without it.

Not proxied: SMTP, LDAP and RADIUS (not HTTP), the TLS probe of the trust store page (a raw TLS connection), the scanner agent (a separate program with its own environment), and image pulls by the Docker daemon (configure the daemon).

## Credentials

User name and password are optional. The password is sealed locally whatever the secret-storage mode (a vault-held value would itself need an outbound call through this proxy), is never returned by the API and never written to the audit trail. Leaving the field empty keeps the stored password; "Remove the stored password" clears it.

A proxy that inspects TLS re-signs every site with its own CA: import that CA in the [trust store](trust-store.md), or every HTTPS feed fails with a certificate error.

## API

| Method | Path | What |
|---|---|---|
| GET | `/api/v1/admin/outbound-proxy` | The setting, without the password (`has_password`), plus the proxy variables present in the environment |
| PUT | `/api/v1/admin/outbound-proxy` | Set, change or switch off. Audited as `outbound_proxy.update` (changed fields only, never the password) |
| POST | `/api/v1/admin/outbound-proxy/test` | Fetch an address from this node through the saved setting, or through the unsaved form in `settings`. Audited as `outbound_proxy.test` |

The test reports the route (proxy or direct), the HTTP status and the time. Any HTTP answer, even 403 or a redirect, proves the path works; 407 means the proxy wants credentials.

## After switching it on

The core feeds (CWE, NVD, EPSS, KEV) are retried on the next hourly tick. Intel-plus sources that failed several times back off for up to their interval; to fetch them at once, run `veyrs intel-sources sync --all` (Docker: `veyrs-docker cli intel-sources sync --all`).
