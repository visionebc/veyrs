---
title: ADR 0018: Application security, SBOM, cloud, identity and secrets exposure
purpose: Record how VEYRS extends its coverage to code, dependencies, cloud and container configuration, directory identities and leaked credentials without weakening the ingestion rules, the tenant model or the handling of secrets.
scope: Core application-security ingestion (new scanner formats, OWASP/ASVS/CWE classification, code ownership, secret masking) and the optional modules sbom, cloud, identity and secrets_exposure.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/services/importers/parsers_appsec.py, backend/veyrs/services/appsec.py, backend/veyrs/services/secret_mask.py, backend/veyrs/services/dedupe.py, backend/veyrs/models/appsec.py, backend/veyrs/features/sbom/__init__.py, backend/veyrs/features/sbom/osv.py, backend/veyrs/features/cloud/__init__.py, backend/veyrs/features/identity/__init__.py, backend/veyrs/features/identity/service.py, backend/veyrs/features/secrets_exposure/__init__.py, tests/test_appsec_ingest.py, tests/test_mod_secrets_exposure_masking.py]
related: [functional/application-security.md, functional/sbom.md, functional/cloud-security.md, functional/identity-exposure.md, functional/secrets-exposure.md, ADRs/0009-closure-per-covered-asset.md, ADRs/0010-optional-modules.md]
---

# ADR 0018 - Application security, SBOM, cloud, identity and secrets exposure

**Status:** Accepted · **Date:** 2026-11-29 · **Implemented in:** 0.46 (platform branch, ws=extended)

## Context

VEYRS correlated infrastructure scans well and code, dependency, cloud,
identity and secret findings poorly: half the common tools had no parser, the
ones that did lost their repository context, nothing routed a code finding to
the team that owns the file, and leaked credentials arrived in clear text from
the scanners that report them. The owner asked for the full coverage, every
part switchable off, with the existing ingestion rules intact.

## Decision

1. **One ingestion path.** Every new source - the new parsers (SonarQube,
   TruffleHog, ZAP XML, Dependency-Track, Dependency-Check, tfsec, kube-bench,
   Trivy k8s) and the module analysers (SBOM matches, Kubernetes RBAC, Docker
   configuration, native secrets scanner) - produces `ScanRecord`s and goes
   through `importers.base.ingest`. The rules of that path stay: no asset is
   ever inferred (host-less formats need `target_asset`; module findings exist
   only for a subject, cluster or repository an operator linked to an asset),
   `host_is_artifact` protects image and resource identifiers, and closure by
   absence stays scoped to the covered assets (ADR 0009).
2. **Deduplication: new names only.** Each new scanner name has its own
   `SCANNER_REGISTRY` entry; no pre-existing entry changed, so no stored key
   moves. A test pins the pre-0018 registry. `trivy k8s` is a separate scanner
   (`trivy_k8s`) because its identity includes the workload; changing `trivy`
   itself would have needed a migration.
3. **Classification is context, not identity.** CWE, OWASP Top 10 2021, ASVS
   4.0.3 chapter and repository/branch/commit/path/line go into
   `evidence.appsec` for application-security-shaped records only. They are in
   no deduplication field.
4. **Code ownership is a routing step.** `code_ownership_rules` (CODEOWNERS
   semantics: repository-specific rules outrank `*`, last match wins) are
   consulted after the assignment rules and before the asset owner.
5. **Secrets are masked at ingest.** `services/secret_mask` reduces a secret, in
   memory, to its type, an HMAC-SHA256 fingerprint under an installation key
   that is not in the database (`VEYRS_SECRET_FINGERPRINT_KEY`, else derived
   from the encryption key), the first 4 and last 2 characters (none under 12
   characters) and its length. Parsers call it before a record exists; tools
   that redact the value themselves (Trivy) get a `loc:` fingerprint of the
   place. Tests dump every table, response, log, export and AI context and
   look for the plaintext.
6. **Read-only collectors.** Kubernetes (GET only, bearer token sealed), LDAP/AD
   (read-only bind, ldap3 with the trust store's CA data), Microsoft Graph
   (client credentials, GET only) and repository fetch (archive download or
   a shallow clone) never write to the systems they read. Remediation that
   changes a cloud, a cluster or a directory is not done here: it is proposed
   through SOAR / Sentinel (`propose_action`) under their approval workflow.
7. **Principal credentials are never stored.** The identity collectors read an
   attribute allowlist; password, hash, LAPS and Graph secret fields are
   dropped and tested to be absent.
8. **The OSV seam.** The SBOM matcher reads advisories through one function,
   `features/sbom/osv.local_advisories`, which asks the intel workstream's
   `intel_plus.service.osv_lookup` when that module is on and otherwise the
   SBOM module's own installation-wide store (`sbom_osv_advisories`), filled by
   `veyrs sbom osv-import` or, per tenant and off by default, by on-demand OSV
   `querybatch` calls through the trust store.
9. **Modules, off by default.** `sbom`, `cloud`, `identity`,
   `secrets_exposure`; their routers carry tags in `scope.REFUSED_TAGS`
   (estate-wide inventories: a team-narrowed copy would read as complete).
   Outbound checks (OSV online, public-registry presence for dependency
   confusion) are tenant settings, off by default.

## Consequences

- Rotating the fingerprint key splits the history of a secret into two
  records; operators who plan to rotate `VEYRS_ENCRYPTION_KEY` set
  `VEYRS_SECRET_FINGERPRINT_KEY` explicitly first.
- Two Trivy-reported secrets of the same rule on one image still merge into
  one finding (the `trivy` identity has no location); the secrets module keeps
  them apart. Fixing the core identity is a migration, deferred.
- OSV range evaluation uses the generic version comparator for `ECOSYSTEM`
  ranges; exotic ecosystem orderings may be approximated.
- The work adds 20 tenant tables (`code_ownership_rules` in the core, 19 in
  the four modules) and 2 global tables (the OSV store); switched off, a
  module runs no job and serves no route, and its data stays.
