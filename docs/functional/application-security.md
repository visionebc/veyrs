---
title: Application security coverage
purpose: Describe how VEYRS ingests SAST, SCA, secrets, DAST, IaC, Kubernetes and cloud-posture reports, how such findings are classified (CWE, OWASP Top 10 2021, ASVS), which repository context they carry, how they are routed to the team that owns the code, and how leaked secrets are masked at ingest.
scope: The core scanner import (no optional module) - backend/veyrs/services/importers, services/appsec.py, services/secret_mask.py, the code-ownership table and its routes under /policies/code-owners. Module-level views (SBOM, cloud, secrets exposure) are documented separately.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/services/importers/base.py, backend/veyrs/services/importers/parsers.py, backend/veyrs/services/importers/parsers_modern.py, backend/veyrs/services/importers/parsers_appsec.py, backend/veyrs/services/appsec.py, backend/veyrs/services/secret_mask.py, backend/veyrs/services/dedupe.py, backend/veyrs/services/correlation.py, backend/veyrs/models/appsec.py, backend/veyrs/api/v1/policies.py, backend/veyrs/api/v1/integrations.py, frontend/console/app.js, tests/test_appsec_parsers.py, tests/test_appsec_ingest.py]
related: [functional/engagements-scan-import.md, functional/integrations.md, functional/README.md]
---

# Application security coverage

Application-security reports enter VEYRS through the same unified ingest as
network scans (`POST /api/v1/integrations/imports`, the agents, the scanner
connectors). There is no separate module and nothing to switch on: a parser
turns the report into scan records, and the normalizer resolves the asset,
the vulnerability, the deduplication identity, scoring, assignment and SLA
exactly as for Nessus or Qualys.

Console: reports are uploaded under *Settings → Data intake → Data sources →
Scanner import* (also linked from Findings as *Import scan results*). The form
sends the file, the format, dry run, `create_assets`, `close_absent`, the
inventory options and the minimum severity (`frontend/console/app.js:7705-7716`);
`target_asset`, `repository`, `branch_tag` and `commit_hash` are API-only form
fields of `POST /integrations/imports` (`api/v1/integrations.py:227-252`), so in
the console a host-less report needs `create_assets`. The code-ownership routes
below have no console page: they are API only.

Two ingestion rules matter most for code and cloud reports:

- **No inferred asset.** A SAST, SCA, secrets, kube-bench or IaC report names
  no host. Its records are rejected unless the import names the artefact with
  `target_asset` (an existing asset such as `acme-web`), or `create_assets` is
  on. Container, Kubernetes and cloud records carry an artefact identifier
  (image reference, cluster name, resource ARN) flagged `host_is_artifact`, so
  a colon in `redis:7` is never read as a port.
- **Per-scanner identity.** Each scanner has its own deduplication config
  (`SCANNER_REGISTRY`, `services/dedupe.py:155-218`; `GET /api/v1/engagements/dedupe-registry`). Adding the parsers below added
  registry entries for new scanner names only; no existing entry changed, so
  no stored finding re-keys (pinned by `tests/test_appsec_parsers.py`).

## Supported formats

| Source key | Tool and format | Finding = | Identity (dedupe) |
|---|---|---|---|
| `sarif`, `codeql` | SARIF 2.1.0 (CodeQL, Snyk Code, ESLint, ...) | rule at file:line | tool fingerprint, else rule+file+line+asset |
| `semgrep` | Semgrep JSON | rule at file:line, CWE + OWASP from metadata | fingerprint, else rule+file+line+asset |
| `bandit` | Bandit JSON | test at file:line | rule+file+line+asset |
| `sonarqube` | SonarQube issues API / hotspots API JSON | security issue or hotspot at file:line | issue key, else rule+file+line+asset |
| `gitleaks` | Gitleaks JSON | secret at file:line (masked) | title+file+line+asset |
| `trufflehog` | TruffleHog v3 JSON Lines | secret at file:line (masked) | secret fingerprint+file+line+asset |
| `trivy` | Trivy JSON (image, fs, repo, config, secrets) | package CVE / misconfiguration / secret | CVE+package+version+asset |
| `trivy_k8s` | `trivy k8s --format json` (Resources and the older split lists) | as above, per workload | CVE+rule+package+version+workload+asset |
| `grype` | Grype JSON | package CVE | CVE+package+version+asset |
| `dependency_track` | Dependency-Track FPF export or findings API array | component x vulnerability | CVE+component+version+asset |
| `dependency_check` | OWASP Dependency-Check JSON | dependency x vulnerability | CVE+component+version+asset |
| `npm_audit`, `pip_audit`, `dependabot` | npm audit v1/v2, pip-audit, Dependabot alerts API | package advisory | CVE+package+asset |
| `checkov` | Checkov JSON | failed check on a resource | check+file+asset |
| `tfsec` | tfsec JSON (failed results only) | rule at file:line | rule+file+line+asset |
| `kube_bench` | kube-bench JSON (FAIL and WARN results) | CIS benchmark check per node type | check+node type+asset |
| `prowler` | Prowler native JSON and OCSF JSON (AWS, Azure, GCP, Kubernetes) | failed check on a cloud resource | check+resource+title |
| `nuclei` | Nuclei JSON Lines | template match on a URL | template+matcher+URL as tool id, else template+endpoint+severity |
| `zap` | ZAP JSON report and traditional XML report | alert with N instances | title+CWE+asset |

Both ZAP formats produce identical records, so an XML import and a JSON import
of the same scan update the same findings. Records that are decisions already
taken in the source tool are not imported: SonarQube issues resolved as fixed,
false positive or won't-fix, hotspots reviewed safe, Dependency-Track findings
suppressed or analysed as false positive / not affected, tfsec passed or
ignored results, kube-bench PASS/INFO rows, Prowler PASS rows. SonarQube
quality-only issues (bugs and code smells without a security impact) are not
vulnerabilities and are skipped.

Prowler records additionally carry the cloud context in `evidence`: `provider`,
`resource_type`, `resource_name`, `resource_region`, `account_name` and
`resource_tags` (from OCSF `cloud`/`resources[]` or the native `Provider`,
`ResourceType`, `ResourceName`, `ResourceTags`). The cloud module reads them
for asset discovery; they are evidence only and change no identity.

## Classification: CWE, OWASP Top 10 2021, ASVS

During ingest every application-security record - one with a CWE, a
tool-stated OWASP category, a file, a component or a repository - gets
`finding.evidence["appsec"]`:

```json
{"cwe": "CWE-89", "owasp_top10_2021": ["A03:2021"], "asvs": ["V5"],
 "repository": "acme/web", "branch": "main", "commit": "0123abcd",
 "path": "app/db.py", "line": 10, "component": null, "version": null}
```

- **CWE** is the one the tool states (SARIF tags, Semgrep metadata, SonarQube
  rule security standards, ZAP `cweid`, Nuclei classification,
  Dependency-Track and Dependency-Check `cwes`).
- **OWASP Top 10 2021** is the union of what the tool states (normalised to
  `A03:2021`; SonarQube's `owaspTop10-2021:a3` is translated) and the category
  whose official CWE list contains the CWE. Labels from the 2017 list are
  dropped, never renumbered: A1:2017 is Injection, A01:2021 is Broken Access
  Control. A package with an advisory against it is also `A06:2021`
  (Vulnerable and Outdated Components).
- **ASVS 4.0.3** is the chapter (V1-V14) whose requirements reference the CWE.
  The map is coarse on purpose: a CWE does not pin one ASVS requirement
  (`classify`, `services/appsec.py:143-156`; `CWE_TO_ASVS`, `:114-117`).

Network-scanner records (Nessus, Qualys, Greenbone, nmap) carry none of these
signals and are left untouched. None of the fields is part of a deduplication
config.

## Repository context

The record's own values win (SonarQube project and branch, TruffleHog and
Gitleaks commit, TruffleHog repository); the import fills the gaps with the
form fields `repository`, `branch_tag` and `commit_hash`. `repository` is
recorded on the import run's options. Repository names compare normalised:
`https://git.example.com/acme/web.git`, `git@git.example.com:acme/web.git`
and `acme/web` are the same repository.

## Remediation ownership (code owners)

`code_ownership_rules` maps repository paths to teams with CODEOWNERS
semantics:

- a rule has a repository pattern (`acme/web`, `acme/*`, or `*` for any
  repository), a path pattern (gitignore syntax: a leading or inner `/`
  anchors to the root, `*`/`?` stay within a directory, `**` crosses
  directories, a trailing `/` means "everything under"), and a team - or no
  team, which states "explicitly unowned";
- rules naming the repository outrank `*` rules; within a tier the **last**
  matching rule wins, as in a CODEOWNERS file.

Routing order for a new or refreshed finding: the declarative assignment rules
first; then the code owner of `evidence.appsec.repository` + `path` (reason
`codeowners:<pattern>`); then the asset's owner. An "unowned" match falls
through to the asset owner (`services/correlation.py:255-270`).

| Route | Permission | Notes |
|---|---|---|
| `GET /policies/code-owners` | `finding:read` | rules in evaluation order |
| `PUT /policies/code-owners` | `finding:write`, estate-wide identity (`_estate_only`, `api/v1/policies.py:38`) | replaces the list; teams must belong to the tenant; audited `appsec.code_owners.replace` |
| `POST /policies/code-owners/import` | `finding:write`, estate-wide identity | a CODEOWNERS file for one repository; `owners` maps `@org/handle` to a team slug, else the handle's last segment is matched against team slugs; unmatched owners are reported, lines with only unmatched owners are skipped; audited `appsec.code_owners.import` |
| `POST /policies/code-owners/resolve` | `finding:read` | dry run: which rule and team own `{repository, path}` |

## Secrets are masked at ingest

Gitleaks, TruffleHog and Trivy hand over the credential they found. The parser
reduces it in memory, before a record exists, with `services/secret_mask.py`:
only the type, a fingerprint (`v1:` + HMAC-SHA256 under an installation key
that is not stored in the database), the first 4 and last 2 characters (only
for values of 12 characters or more) and the length survive, in
`evidence.secret`. TruffleHog's `Raw`, `RawV2`, `Redacted`, `StructuredData`
and non-descriptive `ExtraData` are dropped from the record entirely; Gitleaks'
`Secret` and `Match` likewise. Trivy redacts the value itself, so its secrets
get a location fingerprint (`loc:`). The installation key is
`VEYRS_SECRET_FINGERPRINT_KEY`, else derived from `VEYRS_ENCRYPTION_KEY` (or
`VEYRS_SECRET_KEY`) (`_key`, `services/secret_mask.py:48-53`); changing it changes every fingerprint.
`tests/test_appsec_ingest.py` proves the plaintext reaches no table row, API
response or log line.
