---
title: SBOM
purpose: Describe the software-bill-of-materials module - CycloneDX and SPDX import with validation, components and the dependency graph, version history and diffs, vulnerable and malicious components from OSV and NVD, license risk policy, dependency-confusion indicators, findings through the unified ingest and CycloneDX export.
scope: The optional module `sbom` (feature package backend/veyrs/features/sbom, API tag "sbom" under /sbom, the job sbom.rematch, the console module sbom.js). Scanner reports that are not SBOMs (Trivy, Grype, Dependency-Track...) are imported by the core importers, see application-security.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/sbom/__init__.py, backend/veyrs/features/sbom/models.py, backend/veyrs/features/sbom/parsers.py, backend/veyrs/features/sbom/purl.py, backend/veyrs/features/sbom/licenses.py, backend/veyrs/features/sbom/osv.py, backend/veyrs/features/sbom/registry.py, backend/veyrs/features/sbom/service.py, backend/veyrs/features/sbom/api.py, backend/veyrs/features/sbom/jobs.py, backend/veyrs/features/intel_plus/service.py, backend/veyrs/services/engagements.py, backend/veyrs/security/scope.py, backend/veyrs/cli.py, frontend/console/modules/sbom.js, tests/test_mod_sbom_parsers.py, tests/test_mod_sbom_api.py]
related: [functional/README.md, functional/modules.md, functional/intel-plus.md]
---

# SBOM

The `sbom` module (name "SBOM", domain "Application Security", **off by
default**) keeps the software bills of materials of the organization's
applications, images and services, tells which components are vulnerable,
malicious, license-risky or look like dependency-confusion targets, and raises
findings for the ones deployed on a known asset. While it is off the API
answers 404 `module_disabled`, the daily job does not run, no OSV or registry
call is made and the console does not load `sbom.js`; stored data is kept.

## Concepts

| Concept | Table | Meaning |
|---|---|---|
| Subject | `sbom_subjects` | What an SBOM describes (an application, image, service). Optional links: **deployed on** an asset (`asset_id`), part of a business service (`business_service_id`), a free-text application name. |
| Version | `sbom_versions` | One imported document of a subject: number, format, spec version, serial, document hash, root reference, tools/timestamp, validation warnings, counts. Re-importing the same bytes into the same subject is refused (409). |
| Component | `sbom_components` | bom-ref / SPDXID, type, name, group, version, purl, CPE, OSV ecosystem and package name (from the purl), supplier, scope, hashes, SPDX license expression and its risk class, root / direct flags and the shortest depth from the root, match flags. |
| Dependency | `sbom_dependencies` | One edge parent -> child of a version. |
| Vulnerability match | `sbom_vulnerabilities` | One advisory matched to one component: source (`osv`, `nvd`, `intel`), aliases, severity, CVSS, fixed versions, malicious flag, the dependency chains and whether it is direct. Recomputed by every match. |
| Settings | `sbom_settings` | Per tenant: license policy, internal namespaces, `osv_online`, `registry_check`, `generate_findings`, `high_version_threshold`. |
| OSV store | `sbom_osv_advisories`, `sbom_osv_packages` | **Global** (installation-wide, no RLS): OSV advisories and the (ecosystem, package) index. Public intelligence, no customer data. |

Every tenant table uses `TenantMixin`: row-level security is enabled and forced on it, so a
session bound to one organization cannot read another's SBOMs. The two OSV tables are
installation-wide and have no RLS.

## Formats and validation

| Format | Detected by | Versions |
|---|---|---|
| CycloneDX JSON | `bomFormat: "CycloneDX"` | specVersion 1.4, 1.5, 1.6 |
| CycloneDX XML | namespace `http://cyclonedx.org/schema/bom/1.x` | 1.4, 1.5, 1.6 |
| SPDX JSON | `spdxVersion` | SPDX-2.2, SPDX-2.3 |
| SPDX tag-value | `SPDXVersion:` line | SPDX-2.2, SPDX-2.3 |

Readers are written from the published specifications. XML is parsed with
entity declarations refused (`services.xmlsafe`). **Errors** make a document
unusable and are all reported at once (HTTP 422, `detail = {error:
"sbom_invalid", errors: [...], warnings: [...]}`): unsupported spec version,
wrong document identity (SPDX `SPDXRef-DOCUMENT`), a component without a name
or SPDXID, duplicate component references, more than 50,000 components or
500,000 edges, invalid JSON/XML, files over 32 MB. **Warnings** are kept on
the version: a dependency or relationship naming an unknown component (the
edge is dropped), a described root that is not a component.

What is read: CycloneDX `metadata.component` (the root), nested
`components`, `dependencies[].dependsOn`, `licenses` (`license.id`,
`license.name` -> `LicenseRef-...` unless it is a known id or name,
`expression`; several entries are combined with `AND`), `hashes`, `supplier`
(or `publisher`), `purl`, `cpe`, `scope`. SPDX packages with `versionInfo`,
`supplier` (the `Organization:`/`Person:` prefix and an e-mail are dropped),
`licenseConcluded` (else `licenseDeclared`; `NOASSERTION`/`NONE` = none),
`checksums` (stored with CycloneDX algorithm names), `externalRefs` purl and
`cpe23Type`, `primaryPackagePurpose`; `DESCRIBES`/`documentDescribes` give the
root; `DEPENDS_ON`, `CONTAINS`, `HAS_PREREQUISITE` are parent -> child edges,
`DEPENDENCY_OF`, `*_DEPENDENCY_OF`, `CONTAINED_BY`, `PREREQUISITE_FOR` the
reverse.

**Graph.** Direct dependencies are the root's children; when a document has
no usable root, every component nothing depends on is top-level. Depth is the
shortest distance from the root (BFS); components not reachable keep no depth.

## Matching

`service.match_version` runs on every import, on `POST /versions/{id}/rescan`
and in the daily job. Per component:

1. **OSV.** Packages with an ecosystem, name and version are looked up through
   `osv.local_advisories(session, packages)` -- **the seam** with the
   threat-intelligence module, see below. An advisory matches when one of its
   `affected[]` entries for that ecosystem and package lists the version
   explicitly or one of its `SEMVER`/`ECOSYSTEM` ranges covers it (the OSV
   evaluation algorithm: events sorted, `introduced` opens, `fixed`/`limit`
   close at the version, `last_affected` closes after it; `GIT` ranges are
   ignored). Versions are compared with `services.versions.compare`, an
   approximation of each ecosystem's own ordering. Withdrawn advisories never
   match. Package names compare case-insensitively in npm, NuGet, crates.io,
   RubyGems and Packagist, PEP 503-normalized in PyPI.
2. **Malicious packages**: an OSV id starting `MAL-` marks the component
   malicious (severity critical).
3. **NVD**: a component with a CPE is matched against the core
   `cve_cpe_match` rows of the same part:vendor:product with
   `correlation.match_covers` -- exactly the rule that produces infrastructure
   findings. A CVE already among a matched OSV advisory's aliases is not
   listed twice.
4. **Chains**: for every vulnerable component, up to three shortest
   dependency chains root -> ... -> component are stored and shown (for an
   inherited, transitive vulnerability they show the path it arrives by).
5. **License decision** from the class and the tenant policy.
6. **Dependency confusion**: components whose package name matches one of
   the tenant's internal namespace patterns (`{"ecosystem": "npm" | "*",
   "pattern": "@acme/*"}`, glob, case-insensitive) get indicators:
   `internal_name`, `no_private_repository` (the purl carries no
   `repository_url` qualifier), `high_version` (major version at or above
   `high_version_threshold`, default 99), and -- only with `registry_check`
   on -- `public_registry` (a package of that name exists on npm, PyPI, Maven
   Central or NuGet; at most 50 lookups per match, a failed lookup is
   "unknown", never "absent"; the lookups go through the trust store, the
   outbound proxy and the outbound guard).

### The OSV seam

`osv.local_advisories(session, packages)` is the only reader of advisory data:

1. If the `intel_plus` module is installed and on (it is on by default), it
   calls `veyrs.features.intel_plus.service.osv_lookup(session, packages)` with
   `packages = [{"ecosystem", "name"}]`, which returns
   `{"<ecosystem>:<name>": [<OSV JSON advisory>]}` from the intel_plus OSV
   source. Intel_plus answers only for the ecosystems its OSV source has
   synchronised (PyPI, Go, Maven, NuGet, RubyGems, crates.io and Packagist by
   default): a key present in the answer, even with no advisory, is its
   verdict; a package whose key is absent falls through to step 2. A missing
   module or function, the module being off, or an exception means "absent" for
   every package (`backend/veyrs/features/sbom/osv.py:222-268`).
2. Every other package is read from the module's own global store, filled by
   `osv.import_osv(session, bytes)` (one advisory, a JSON array, JSON Lines, or
   a zip of advisory files such as OSV's per-ecosystem `all.zip`) and -- when a
   tenant switched `osv_online` on -- by `osv.query_online`: `POST
   https://api.osv.dev/v1/querybatch` with the components' purls, then `GET
   /v1/vulns/{id}` for each advisory not stored or modified since (at most
   1,000 queries and 500 fetches per match). Calls go through
   `trust_store.httpx_verify()`, the outbound proxy and `net_guard.check_url`. An online failure
   is reported in the match result and matching continues offline.

## Licenses

| Class | Examples |
|---|---|
| permissive | MIT, BSD-2/3-Clause, Apache-2.0, ISC, Zlib, Unlicense, CC0-1.0, BSL-1.0 |
| weak_copyleft | LGPL-*, MPL-*, EPL-*, CDDL-*; a GPL **WITH** a linking exception (Classpath, GCC runtime, LLVM...) |
| strong_copyleft | GPL-*, EUPL-*, CC-BY-SA-* |
| network_copyleft | AGPL-*, SSPL-1.0, OSL-*, RPL-*, CPAL-1.0 |
| unknown | anything else: `LicenseRef-*`, no license, `NOASSERTION` |

Expressions follow SPDX annex D (`WITH` > `AND` > `OR`). `OR` takes the least
restrictive operand (the recipient may choose), `AND` the most restrictive;
`unknown` ranks above every class for `AND` and loses every `OR` against a
known license. Default policy: permissive and weak copyleft **allow**, strong
copyleft and unknown **warn**, network copyleft **deny**. The classification
is policy input, not legal advice.

## Findings

Findings are raised **only for a subject deployed on an asset** -- VEYRS never
infers which asset an SBOM belongs to. `sync_findings_for_asset` collects the
records of the latest version of EVERY subject deployed on that asset and
sends them through the unified ingest in one call (`importers.base.ingest`,
scanner `sbom`, `target_asset` = the asset), so re-matching one subject never
reads as another subject's findings going absent. Records:

| Record | plugin_id | unique_id | Severity |
|---|---|---|---|
| vulnerable component | advisory id (OSV id or CVE) | `<advisory>:<purl or ref>` | the advisory's |
| malicious package | `MAL-...` | `<advisory>:<purl>` | critical |
| denied license | `license:<class>` | `license:<purl>` | medium |
| dependency confusion (`public_registry` or `high_version`) | `dependency-confusion` | `confusion:<purl>` | high / medium |

Deduplication: registry entry `sbom` = `hash_code(plugin_id, unique_id,
asset)`. CVE aliases become the finding's CVE (an NVD-known CVE gets the
authoritative score). Evidence `sbom` carries the subject, version, source,
aliases, chains, direct flag and purl. A component that disappears from the
next version is reconciled by the core per-test absence rule: the SBOM ingest
lands in the default "Continuous scanning" engagement, whose scheduled type
closes a finding after it is missing from two consecutive syncs of that asset
(`backend/veyrs/services/engagements.py:48-52,276-281`). Changing a subject's
asset or deleting it re-syncs the affected assets. `generate_findings: false`
keeps results in the module only.

## Export

`GET /versions/{id}/export` writes CycloneDX 1.5 JSON: `metadata.component`
(the root, or the subject), tools (VEYRS and its version), every component
(type, bom-ref, group, name, version, supplier, scope, hashes, licenses as an
id or an expression, purl, CPE) and the dependencies. Importing an export
gives back the same components, licenses, hashes, direct flags and edges.

## API (prefix `/sbom`, tag `sbom`)

Permissions: `sbom:read` for every GET, `sbom:write` for subjects, import and
re-match, `sbom:delete` for deleting subjects and versions, `sbom:admin` for
the settings. Every write is audited (`sbom.subject.create|update|delete`,
`sbom.import`, `sbom.version.delete`, `sbom.rescan`, `sbom.settings.update`).
The tag is in `security.scope.REFUSED_TAGS`: a team-scoped principal is
refused, because an SBOM inventory has no team owner.

| Method | Path | |
|---|---|---|
| GET | `/summary` | subjects, components, vulnerabilities by severity, malicious, license classes (latest versions) |
| GET / POST | `/subjects` | list (`q`, paging) / create (`name`, `description`, `application`, `asset_id`, `business_service_id`) |
| GET / PATCH / DELETE | `/subjects/{id}` | detail / update and link or unlink (`unlink_asset`, `unlink_business_service`) / delete |
| POST | `/import` | multipart: `file`, `format` (auto), `subject_id` or `subject_name`, `asset_id` |
| GET | `/subjects/{id}/versions` | history, newest first; `limit` (default 200, at most 1,000), `offset`, `total` |
| GET / DELETE | `/versions/{id}` | detail (root, license classes, severities) / delete |
| GET | `/versions/{id}/components` | filters `q`, `ecosystem`, `license_class`, `direct`, `vulnerable` |
| GET | `/versions/{id}/graph` | nodes and edges (bounded by `max_nodes`) |
| GET | `/versions/{id}/vulnerabilities` | with chains; `inherited=true|false`; worst first (malicious, severity, CVSS, component name), sorted by the database; `limit` (default 500, at most 5,000), `offset`, `total` (the console says when it shows only the first page) |
| GET | `/versions/{id}/licenses` | class counts, policy, components that need attention |
| GET | `/versions/{id}/confusion` | components with indicators |
| POST | `/versions/{id}/rescan` | re-match now (and refresh findings) |
| GET | `/versions/{id}/export` | CycloneDX 1.5 JSON attachment |
| GET | `/diff?from=&to=` | added / removed / upgraded / downgraded / unchanged between two versions of one subject |
| GET / PUT | `/settings` | settings |

**Diff.** Components are keyed by their purl without version, else
ecosystem/type + group + name. A key present in both versions with one
version each side is an upgrade or downgrade (by `versions.compare`); a key
with several versions on a side is reported as the removed and added versions.

## Job

`sbom.rematch` (daily): re-matches the latest version of every subject of
every active organization (each under its own RLS binding, one failure does not
stop the sweep) and refreshes findings of deployed subjects.

**Retention.** No `veyrs prune` rule covers the SBOM tables: versions,
components, matches and the OSV store are kept until a version or subject is
deleted.

## Console

`sbom.js` adds "Application security -> SBOM": overview (counters, severity
donut, license bars), subject list, subject detail (version picker; tabs
Components, Vulnerabilities with chains, Licenses, Dependency confusion,
Changes; import a new version, re-match, export, edit/link, delete) and
Settings -> Application security -> SBOM policy (license policy per class,
internal namespace patterns, outbound lookups, findings switch).

## Loading OSV data offline

`veyrs sbom osv-import FILE` (`osv.import_osv`) loads an OSV export (one JSON
advisory, a JSON array, JSON Lines or a zip of JSON files) into the global
store and prints how many advisories were stored and skipped
(`backend/veyrs/cli.py:841-860`). A zip may unpack to 2 GiB in total
(`MAX_IMPORT_BYTES`); import a larger export one ecosystem at a time. Without OSV data (and without the
intel module or `osv_online`), only NVD CPE matches are found.
