---
title: TLS trust store
purpose: Document the installation trust store - the certificate authorities VEYRS accepts when it connects out - and how every outbound client uses it.
scope: backend/veyrs/services/trust_store.py, backend/veyrs/api/v1/trust_store.py, backend/veyrs/models/trust.py and the outbound clients that read them. The certificate VEYRS itself presents to browsers is not covered here.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/services/trust_store.py, backend/veyrs/api/v1/trust_store.py, backend/veyrs/models/trust.py, backend/veyrs/models/base.py, backend/veyrs/api/v1/updates.py, backend/veyrs/security/platform.py, frontend/console/app.js, tests/test_trust_store.py]
related: [functional/administration-platform.md, functional/updates.md, functional/integrations.md, functional/cmdb-asset-sources.md, security/security-architecture.md]
---

# TLS trust store

Console: Settings → Platform → **Trust store** (`#/admin?tab=truststore`, `adminTrustStore` in `frontend/console/app.js`).

## Why it exists

Enterprise estates sign internal services (CMDB, ITSM, scanners, directory, identity provider, mail relay, vault) with their own certificate authority. Before 0.40.0 every outbound client in VEYRS verified against the public roots only, so a connector pointing at an internal service had two options: verification on (fails with "unable to get local issuer certificate") or verification off. The trust store is where the company root goes.

## Rules

- **Added to the public roots, never substituted.** The verification context is the system store + certifi + the enabled private CAs. With no private CA, httpx keeps its own default (`verify=True`).
- **Never downgrades to no verification.** If the table cannot be read, clients fall back to the public roots: internal endpoints fail visibly, nothing is silently unverified.
- **A connector's own "verify TLS: off" stays off.** The store only changes what *verified* connections accept.
- **CA certificates only.** A certificate without `basicConstraints CA:TRUE` is rejected with the reason; a server's self-signed leaf has no CA to trust.
- **Installation-wide.** Table `trusted_cas` is in `GLOBAL_TABLES` (`backend/veyrs/models/base.py:89-95`; no `organization_id`, no RLS): TLS verification is process-wide. Only platform administrators can read or change it: every route depends on `platform_admin` (`backend/veyrs/api/v1/updates.py:29`), which accepts an account with `is_superuser` or one holding `platform:admin` in the home organization (`backend/veyrs/security/platform.py:66`); API keys never qualify.
- **Idempotent per fingerprint; disabled is not deleted.** Re-importing a CA updates its row in place; `is_enabled=false` takes it out of every verification and keeps the record (`import_pem`, `backend/veyrs/services/trust_store.py:147`).
- **Database is the source of truth; nothing is written to disk.** Each process builds its context in memory and re-reads the enabled set every 30 seconds (`RESOLVE_TTL_S`, `extra_pem`, `services/trust_store.py:52,372`), so a change made through one node reaches the other on its own, and the standby database carries the store. A change through the API resets the cache of the node that made it at once.

## Clients that use it

| Client | Module |
|---|---|
| Asset sources (CMDB, NetBox) | `services/cmdb.py` |
| Scanner connectors | `services/scanners.py` |
| ITSM (Jira, ServiceNow…) and Confluence | `services/itsm.py` (`services/docs.py` reuses its transport) |
| Directory (LDAPS / StartTLS) | `services/ldap_auth.py` (`ca_certs_data`) |
| Single sign-on (OIDC discovery, token exchange) | `services/oidc_auth.py` |
| SMTP STARTTLS (notifications, e-mail 2FA) | `services/notifications.py`, `security/mfa_delivery.py` |
| Telegram 2FA | `security/mfa_delivery.py` |
| AI providers and their token endpoints | `services/ai/providers.py`, `services/ai/token_auth.py` |
| Secret vault (when `VEYRS_VAULT_CA_FILE` is not set) | `security/secret_vault.py` |
| Update check | `services/updates.py` |
| Intelligence feeds | `intel/feeds.py` |
| Optional modules: intel-plus sources, TIP feeds, XDR connectors, cloud and identity collectors (including the module's LDAP collector), SBOM registries and OSV, secrets-exposure fetches, Sentinel peers, WAF devices and metrics, business-service metrics, the ClickHouse event store | `features/<module>/…` (`intel_plus/http.py`, `tip/http.py`, `xdr/connectors.py`, `cloud/collector.py`, `identity/graph_collector.py`, `identity/ldap_collector.py`, `sbom/registry.py`, `sbom/osv.py`, `secrets_exposure/fetch.py`, `sentinel/peer.py`, `sentinel/fortiweb.py`, `sentinel/metrics.py`, `bizservices/service.py`, `events/store/clickhouse.py`) |

httpx clients take `httpx_verify()` (`True` when no private CA is enabled, a context otherwise, `False` only for a connector set to not verify), ldap3 takes `ca_data()` (certifi plus the private CAs), SMTP takes `ssl_context()` (`services/trust_store.py:404-448`). `tests/test_trust_store.py::test_every_module_that_opens_outbound_tls_goes_through_the_trust_store` (`tests/test_trust_store.py:352`) fails if a module imports `httpx`, `smtplib` or `ldap3` without referencing the trust store. The scan agent is a separate program and keeps its own TLS configuration.

## API

All under `/api/v1/admin/trust-store`, platform administrators only, every change audited.

| Method and path | What |
|---|---|
| `GET /admin/trust-store` | CAs with a state (`valid`, `expiring`, `expired`, `not_yet_valid`), summary (total, enabled, roots, intermediates, expired, expiring within 30 days), chain gaps, number of public roots, `refresh_seconds` |
| `POST /admin/trust-store` | Import `{pem, name?, note?}`: one certificate, a chain, or DER. 201 with `imported`, `updated`, `rejected`; 422 when nothing was a CA or the input is not a certificate. Audit `trust_store.import` |
| `GET /admin/trust-store/{id}` | Decoded content (subject, issuer, serial, validity, key, signature algorithm, SHA-256 and SHA-1, extensions, PEM); 404 when unknown |
| `PATCH /admin/trust-store/{id}` | `is_enabled`, `name`, `note`; 409 when another CA has the name. Audit `trust_store.update` |
| `DELETE /admin/trust-store/{id}` | Remove. Audit `trust_store.delete` |
| `POST /admin/trust-store/probe` | `{host, port}` (host name or IP address, no scheme): TLS handshake from the API node against the current store, through the outbound guard (`net_guard.pinned_address`: link-local and metadata addresses are refused, loopback only with `VEYRS_OUTBOUND_ALLOW_LOOPBACK`, private ranges per `VEYRS_OUTBOUND_ALLOW_PRIVATE`; every connection of the probe goes to the one address judged, answering `reachable: false` with the guard's reason otherwise); returns `reachable`, the presented certificate, `chain_ok`, `hostname_ok`, `verified`, a `reason` and an `advice`; 422 for a bad host or port. Audit `trust_store.probe` |

## Diagnosis

"Test a server" checks the chain with host-name checking off and on (`probe`, `services/trust_store.py:515`); together they name the fix. A server that does not complete a handshake is reported as unreachable, not untrusted.

| Outcome | Meaning | Fix |
|---|---|---|
| chain and name verify | nothing to do | keep verification on |
| chain trusted, name wrong | the certificate does not cover the address the connector uses | use a name from its SAN, or re-issue with that name |
| issuer not trusted | the CA that signed it is not in the store | import that CA (and any intermediate above it) |
| self-signed | the server is its own issuer | re-issue from your CA, or keep verification off for that connector |
| expired | the server certificate lapsed | re-issue; trusting a CA cannot rescue it |

An enabled intermediate whose issuer is neither in the store nor a public root is shown as an **incomplete chain**: it imports cleanly but every handshake through it fails.
