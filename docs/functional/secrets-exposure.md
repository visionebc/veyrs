---
title: Secrets exposure
purpose: Describe how VEYRS finds, unifies, masks and tracks leaked credentials - the native scanner, the Gitleaks/TruffleHog/Trivy imports, deduplication by fingerprint, masking at ingest and remediation guidance.
scope: The optional module `secrets_exposure` (feature package backend/veyrs/features/secrets_exposure, API tag "secrets exposure" under /secrets-exposure, two jobs, console module secrets_exposure.js). The core secret-masking helper services/secret_mask.py and the parsers that call it are described where they matter here.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/secrets_exposure/__init__.py, backend/veyrs/features/secrets_exposure/models.py, backend/veyrs/features/secrets_exposure/rules.py, backend/veyrs/features/secrets_exposure/scanner.py, backend/veyrs/features/secrets_exposure/fetch.py, backend/veyrs/features/secrets_exposure/service.py, backend/veyrs/features/secrets_exposure/guidance.py, backend/veyrs/features/secrets_exposure/jobs.py, backend/veyrs/features/secrets_exposure/api.py, backend/veyrs/services/secret_mask.py, backend/veyrs/services/importers/parsers_appsec.py, backend/veyrs/services/importers/parsers_modern.py, backend/veyrs/security/scope.py, frontend/console/modules/secrets_exposure.js, tests/test_mod_secrets_exposure_rules.py, tests/test_mod_secrets_exposure_api.py, tests/test_mod_secrets_exposure_masking.py]
related: [functional/application-security.md, functional/engagements-scan-import.md, functional/modules.md, functional/README.md]
---

# Secrets exposure

The `secrets_exposure` module (name "Secrets exposure", domain "Application
Security", **off by default**) answers "which credentials have leaked, where,
and have we dealt with them?". It brings together the secret findings of
Gitleaks, TruffleHog and Trivy with its own scanner for uploaded files,
archives and configured repositories, deduplicates them by a keyed
fingerprint, and tracks each leaked secret through revocation and rotation.

## What VEYRS keeps of a secret (masking at ingest)

The plaintext of a secret is reduced **in memory, at the moment it is read**
(`services/secret_mask.py`) and never reaches the database, a log line, an API
response, AI context or an export. What is kept:

| Field | Content |
|---|---|
| `type` | the rule that matched (`github_token`, `aws_access_key_id`, a Gitleaks rule id...) |
| `fingerprint` | `v1:` + the first 32 hex characters of HMAC-SHA256(installation key, secret) |
| `preview` | first 4 and last 2 characters (`ghp_…Q7`) when the secret is at least 12 characters; otherwise `…` |
| `length` | the number of characters |
| location | repository, path, line, commit, archive member, asset |

The HMAC key is derived by HKDF-SHA256, with its own info string, from
`VEYRS_SECRET_FINGERPRINT_KEY` when set, otherwise from `VEYRS_ENCRYPTION_KEY`
(or VEYRS_SECRET_KEY; `backend/veyrs/services/secret_mask.py:47-52`). It is never stored in the database, so a copy of the database
cannot be used to brute-force short secrets back from their fingerprints.
Changing the key changes every fingerprint: existing records stay, new
sightings of the same value start a new record.

Where the values come from and how each path drops them:

- **Gitleaks**: the parser masks `Secret` and never keeps `Secret`/`Match`.
- **TruffleHog**: the parser masks `Raw` (else `RawV2`) and drops `Raw`, `RawV2`,
  `Redacted`, `ExtraData` and `StructuredData`; a row with neither value gets a
  `loc:` fingerprint of repository, file, line and commit.
- **Trivy**: Trivy redacts the value itself, so the sighting gets a `loc:`
  fingerprint (an HMAC of artifact, location or target, rule and line) instead; its
  `Match` and `Code` are never kept.
- **Native scanner**: every match is passed to `secret_mask.describe` inside
  the rule loop; the scanner's result type has no field for a value.

`tests/test_mod_secrets_exposure_masking.py` proves it: it feeds secrets
through every path (upload, Gitleaks / Trivy / TruffleHog imports, the normal
import API plus sync, a repository clone with an access token), then dumps
every table the tenant can read, every API response of the module, all log
records at DEBUG and stdout/stderr, the CSV and JSON exports and the AI
context, and asserts that no plaintext value, no repository token and no
unkeyed SHA-256 of a value appears anywhere.

## Ways in

| Path | Route | Findings |
|---|---|---|
| Upload a file or archive | `POST /secrets-exposure/scan` | on the chosen asset only (scanner `secrets_exposure`) |
| Import a report | `POST /secrets-exposure/import` (`source` gitleaks / trufflehog / trivy or detected) | through the core importer like any scan (`target_asset` for host-less reports) |
| Normal scanner imports | `POST /integrations/imports`, then `POST /secrets-exposure/sync` or the `secrets_exposure.sync` job (every 15 minutes) | already created by the import |
| Repository | `POST /secrets-exposure/repositories/{id}/scan` queues, the `secrets_exposure.scan` job runs | on the repository's linked asset only |

The sync is generic: it folds every finding whose `evidence` carries a
`secret` block, whatever scanner wrote it, so a future parser that masks at
parse time is unified without changes here. No path ever infers an asset:
without a linked asset, results are kept as sightings and no finding is
created. On the module's own paths (upload, report import, repository scan)
absence never closes a secret finding (`close_absent=false`): a secret removed
from the current tree is still in the history. Findings created by a normal
`POST /integrations/imports` follow that import's own absence rules.

## Deduplication across sources

One exposed secret per tenant and fingerprint, with one sighting per
(source, repository, path, line, commit, archive member, asset). The same
token reported by Gitleaks in a commit and found by the native scanner in a
checkout is one secret with two sightings. A `loc:` sighting from Trivy is
merged into the value-fingerprinted secret seen at the same asset, path and
line, in whichever order the two arrive; the `loc:` record disappears and its
sightings move over.

## The native scanner

Rules (`GET /secrets-exposure/rules`), written from the providers' documented
formats: PEM private keys; Google Cloud service-account key JSON
(`private_key_id` next to `"type": "service_account"`) and Google API keys;
AWS access key ids and secret access keys (with an assignment context); Azure
Storage connection-string account keys and SAS signatures; GitHub classic and
fine-grained tokens; GitLab personal access tokens; Slack tokens and incoming
webhooks; Stripe secret/restricted keys (test keys rated low); JSON Web Tokens
(the header must decode to JSON with `alg`); database URLs with a password
(PostgreSQL, MySQL/MariaDB, MongoDB, Redis, AMQP, SQL Server); `.npmrc`
`_authToken` and `_auth`; `.pypirc` passwords; and a generic rule for
`api_key/secret/token/password = "..."` assignments whose value has a Shannon
entropy of at least 3.5 bits per character. Placeholders, templates and
documentation examples (`${VAR}`, `<password>`, `changeme`, `EXAMPLE`, ...)
are not reported. Overlapping matches go to the more specific rule.

Bounds (`GET /secrets-exposure/rules` shows them): 64 MiB per upload;
200 MiB uncompressed in total; 2 MiB per file (larger files are skipped, not
truncated); 20,000 files per archive or tree; a compression ratio above 100
skips the member; zip, tar and tar.gz are expanded with **one** nested level;
binary files (a NUL byte in the first 8 KiB) and `.git/`, `node_modules/`
and similar directories are skipped. Every skip is counted by reason on the
scan job, so "no secrets" can be told apart from "nothing was read".

## Repositories

A repository (`secretexposure:admin`) has a name, an https URL, an optional
branch, a mode, an optional read-only access token, an optional linked asset,
an enabled flag and a byte cap (default 100 MiB, 1 MiB to 1 GiB). The token is sealed with
`security/secrets` and is write-only: the API returns `has_token` only.

- **archive** downloads a zip or tar.gz (for example a GitHub or GitLab
  archive link) over https only, with `httpx`, the installation trust store and
  the outbound proxy; `net_guard`
  checks the URL and every redirect hop; the token is sent only to the origin
  of the configured URL, never across a redirect to another host; the body is
  streamed under the byte cap.
- **git** runs `git clone --depth 1 --single-branch --no-tags` over https only
  when a `git` binary exists, with `GIT_TERMINAL_PROMPT=0`, no system or global
  config, `GIT_ALLOW_PROTOCOL=https`, the trust store bundle as
  `GIT_SSL_CAINFO`, the token as an `http.extraHeader` passed through
  `GIT_CONFIG_*` environment variables (never on the command line), a timeout,
  and the temporary directory removed afterwards. `net_guard` checks the URL
  first; git resolves the name again itself, which is the residual risk of
  this mode (prefer archive mode where the URL's resolution matters). The
  environment given to git carries no proxy variable, so a clone does not use
  the outbound proxy setting (`backend/veyrs/features/secrets_exposure/fetch.py:110-134`);
  behind a mandatory proxy use archive mode. A clone times out after 300 s.

The `secrets_exposure.scan` job (every 60 s while the module is on) runs up to
5 queued scans per active organization and 50 per run. Errors are recorded on
the job and the repository without the token.

## Status and remediation

Status: `open` → `rotated` | `revoked` | `false_positive` | `accepted`
(`PATCH /secrets-exposure/secrets/{id}`, audited; false positive and accepted
need a reason). Guidance per type (`GET /secrets-exposure/guidance`) always
follows the same order: **revoke** the leaked value at its issuer, **rotate**
to a new least-privilege credential, then **purge history** (git filter-repo /
BFG, force-push, re-clone, invalidate caches) -- purging is hygiene, not
remediation. Rule names of other tools (`github-pat`, `aws-access-token`,
TruffleHog detector names) are folded onto the same guidance.

`GET /secrets-exposure/secrets/{id}/explain` returns `ai_context()`: the masked
metadata, places and guidance -- the only material an AI explanation of a
secret may be given.

## API (prefix `/secrets-exposure`, tag "secrets exposure")

Read (`secretexposure:read`): `GET /summary`, `GET /secrets` (status, type,
severity, q), `GET /secrets/{id}` (sightings and guidance), `GET
/secrets/{id}/explain`, `GET /sightings`, `GET /scans`, `GET /scans/{id}`,
`GET /repositories`, `GET /export?format=csv|json` (masked; audited), `GET
/rules`, `GET /guidance`.
Write (`secretexposure:write`): `PATCH /secrets/{id}`, `POST /scan`, `POST
/import`, `POST /sync`, `POST /repositories/{id}/scan`.
Admin (`secretexposure:admin`): `POST /repositories`, `PATCH
/repositories/{id}`, `DELETE /repositories/{id}`.

The tag is in `security.scope.REFUSED_TAGS`: leaked secrets are an
estate-wide inventory, so team-restricted principals are refused rather than
served a partial list. While the module is off every route answers 404
`module_disabled` and neither job runs.

## Tables (all tenant tables, RLS)

`exposed_secrets` (one per fingerprint), `secret_sightings` (places, unique
per secret and location hash), `secret_repositories` (token sealed),
`secret_scan_jobs` (counts, skip reasons, error -- never content),
`secret_exposure_state` (the findings-sync watermark). Row-level security is
enabled and forced on all five. No `veyrs prune` rule covers them: secrets,
sightings and scan jobs are kept (deleting a repository removes the
repository row; its sightings stay).

## Console

Application security → **Secrets exposure** (overview, filters, upload,
report import, sync, CSV/JSON export), a secret's page (details, status,
remediation, sightings, "what an explanation may see"), **Secret scans**, and
Settings → Data intake → **Secret scanning repositories**.
