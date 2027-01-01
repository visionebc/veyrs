---
title: Software update, installed software and network access
purpose: Document the platform-administrator pages that show the installed version, queue a signed update, list installed software and list every network destination VEYRS needs.
scope: The eight /admin/updates routes and two /admin/system routes plus the version-comparison helper and the console's update notice. The root updater script, installer and backup procedures are owned by the deployment documents.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/updates.py, backend/veyrs/security/platform.py, backend/veyrs/api/v1/system.py, backend/veyrs/services/updates.py, backend/veyrs/services/software_inventory.py, backend/veyrs/services/network_requirements.py, backend/veyrs/services/versions.py, backend/veyrs/config.py, scripts/veyrs-updater.sh, scripts/veyrs-docker-updater.sh, scripts/veyrs-offline-update.sh, infrastructure/systemd/veyrs-updater.path, docker/compose.updates.yaml, veyrs-setup.sh, frontend/console/app.js]
related: [DEPLOYMENT.md, ADMIN_GUIDE.md, reference/configuration.md, api/reference/administration.md, functional/administration-platform.md, security/security-architecture.md]
---

# Software update, installed software and network access

These pages describe the **installation**, not one organization. Every route depends on `platform_admin` (`backend/veyrs/api/v1/updates.py:30-40`), which asks `is_platform_admin` (`backend/veyrs/security/platform.py:67`). Since 0.42.2 a platform administrator is a user with `is_superuser`, or a user holding `platform:admin` **in the home organization** (the oldest active organization, `home_organization_id`, `security/platform.py:37`): Organization Administrators carry it through their wildcard and the built-in role `platform-admin` carries only it. API keys and enrolment-only sessions never qualify; the 403 says who has access. On the host, `veyrs platform-admin --email <you>` grants or revokes `is_superuser` (`platform_admin`, `backend/veyrs/cli.py:837`). The routes carry the tag `administration`. Console: Settings → Platform, entries Installed software, Network access, Software update (`frontend/console/app.js:2325-2331`).

```mermaid
sequenceDiagram
  participant A as Platform admin
  participant API as API (unprivileged)
  participant S as Spool directory
  participant U as veyrs-updater.service (root)
  participant ST as Status directory
  A->>API: POST /admin/updates/apply
  API->>API: status() checks, audit software.update.requested
  API->>S: one request-*.json (atomic rename)
  S-->>U: veyrs-updater.path fires
  U->>U: download, verify signature, backup hook, install, health check
  U-->>ST: status JSON per request, steps
  A->>API: GET /admin/updates (history)
  API->>ST: recent_status reads the JSON files
```

**Legend**: solid arrows are calls or file writes; the API never replaces its own code, only the root updater does (`services/updates.py:1-18`). The spool is `/var/lib/veyrs/update-requests` (`infrastructure/systemd/veyrs-updater.path`); the updater writes one `<id>.json` per request into the separate status directory `VEYRS_UPDATE_STATUS_DIR` (default `/var/lib/veyrs/update-status`), which `recent_status` reads (`services/updates.py:1062`); the status directory default is set at `scripts/veyrs-updater.sh:65`, `:94`.

## Feature: update status

- **What**: `GET /admin/updates?refresh=` returns installed version (`current`), latest release, `signed`, `update_available`, install `mode`, `can_apply` with a human `reason`, `pending` requests, local/uploaded release copies, directories, check metadata, the update `method` and `methods`, the `git` block (newest tag, `can_apply`, `reason`) with `git_source`, and the last updater runs (`history`, from `recent_status`) (`get_updates`, `api/v1/updates.py:68-79`; `status`, `services/updates.py:661-711`).
- **Why**: one answer for the Software update tab, including *why* an update cannot be applied.
- **How it works**: `detect_mode` returns `git` (a `.git` directory, cannot be overridden by configuration), then the value of `VEYRS_INSTALL_MODE` when it is `docker` or `native`, else `docker` (a `/.dockerenv` file), `native` (an `install.sh` tree) or `unknown` (`detect_mode`, `services/updates.py:151-168`). `latest_release` reads `VEYRS_UPDATE_URL` (default the GitHub latest-release API), caches 1 hour on success and 5 minutes on failure, never raises, and an empty URL disables the check (`latest_release`, `services/updates.py:212`). Version comparison uses `services/versions.compare`. `_can_apply` (`services/updates.py:628-658`) refuses, in order: git mode, docker mode (it returns the host re-install command instead), unknown mode, checks disabled or failed, already latest, release without `SHA256SUMS.sig`, no backup configured (`VEYRS_UPDATE_PRE_HOOK`, `BACKUP_DSN` or `VEYRS_UPDATE_SKIP_BACKUP`; since 0.42.4 a database on this host counts as configured, because `scripts/backup.sh` is then the default hook, `default_backup_hook`), request already pending, spool missing or not writable. On top of that, a source the update method excludes is not applicable (see below).
- **Permissions**: platform administrator.
- **Data**: files only: spool `VEYRS_UPDATE_SPOOL` (default `/var/lib/veyrs/update-requests`), status dir `VEYRS_UPDATE_STATUS_DIR`, upload dir. No tables. `history` shows the newest 10 status files (`recent_status`); the root updaters keep the newest 20 status files with their logs and delete older ones (`scripts/veyrs-updater.sh:489`, `scripts/veyrs-docker-updater.sh:80`).
- **Dependencies**: outbound HTTPS to the release API (optional), `scripts/verify-release.sh` for advisory verification of local copies.
- **Errors**: 403 not a platform administrator.
- **Status**: Implemented. On 2026-11-17 (0.39.1) the reference deployment, a git checkout, answered 200 with `mode: git`, `can_apply: false` and the reason "managed by git deploy": a git checkout never self-updates and does not need the `veyrs-updater` units, which serve `install.sh` (native) installs. Tests: `tests/test_phase52_updates.py`, `tests/test_phase55_local_update.py`, `tests/test_phase56_platform_admin.py`.

## Feature: queue an update (apply)

- **What**: `POST /admin/updates/apply` with optional body `{version, source}` where `source` is `release` (default), `upload`, `local` or `git` (0.43.0). Returns **202** `{"status":"queued","request":{...}}` (`apply_update`, `api/v1/updates.py:132-210`).
- **How it works**: for `release` it needs `can_apply` and, if a `version` was sent, it must equal the latest (409 otherwise: the page is stale). For `upload`/`local` the named copy must exist (404) and be applicable (409 with the reason). The request is **audited first** (`software.update.requested`) and only then `request_apply` writes a single `request-<stamp>-<hex>.json` (mode 0600, written under a dot name and renamed so the path unit never sees a half file) containing only `target_version, from_version, requested_by, requested_at, source` (`request_apply`, `services/updates.py:713-758`). A failure to write is audited as `software.update.request_failed` and answered 409. The root updater does the download, signature check against the key of the *installed* tree, pre-update backup, install and health check (`/healthz` and `/readyz`); the API restarts during install.
- **Errors**: 409 (cannot apply, stale version, request pending, spool not writable, bad version string `not a release version`), 404 (no such copy), 403.
- **Exceptional**: only one request may be pending. Git checkouts never self-update. Docker installs update from the console only through an uploaded package and only when the host updater is installed (0.56.0, below).
- **Status**: Implemented (not exercised live: POST is forbidden in the documentation environment).

## Feature: update method and git repository (0.43.0, 0.44.0)

- **What**: `PUT /admin/updates/methods {method}` chooses *Signed packages only* (`packages`), *Git repository only* (`git`) or *Both* (`both`, the default) (`put_update_method`, `api/v1/updates.py:111`; stored installation-wide under `update.methods`, audited `software.update.method_changed`). A source the method excludes is still listed but `can_apply` is false with the reason (`method_allows`, `services/updates.py:286`). `PUT /admin/updates/git {url, token, clear_token}` sets the repository updates are taken from (`put_git_source`, `api/v1/updates.py:82`; `https://`, `ssh://` or `user@host:path`; the token is stored sealed and never returned; audited `software.update.git_source_changed` without the token). `VEYRS_UPDATE_GIT_URL` in `.env` still wins and locks the field (409). Since 0.93.0 (SEC-01) the console can no longer name who may sign the tags: a non-empty `allowed_signers` is refused with 409 (`services/updates.py:387-389`; the field is kept for older consoles and must be empty) and a stored value from an older version is ignored, because whoever chooses the repository must not also choose its signers.
- **How it works**: the API lists the repository's `vX.Y.Z` tags with `git ls-remote` (cached an hour, `git_versions`, `services/updates.py:495`). `_can_apply_git` (`services/updates.py:544-569`) refuses when the method excludes git, the install is a git checkout, Docker or unknown, no repository is configured or readable, the newest tag is not newer, no backup is configured, a request is pending or the spool is not writable. The root `scripts/veyrs-updater.sh` clones the tag, checks the declared version, the tree and the tag signature: a repository set in the console is installed only if its tag verifies against signers the host controls (`VEYRS_UPDATE_GIT_ALLOWED_SIGNERS` in `.env`, else the installed `release/allowed_signers`; refused when that file is missing or empty, `scripts/veyrs-updater.sh:386-390`), and a repository pinned in `.env` follows the same rule unless `.env` also sets `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1`; it then drops `.git` so the install stays native, backs up and runs the tree's installer; the token travels in an HTTP header and URL credentials are redacted from every message.
- **Permissions**: platform administrator. **Tests**: `tests/test_update_methods.py`.
- **Status**: Implemented.

## Feature: chunked release upload

- **What**: `POST /admin/updates/uploads` (start, 201, returns `upload_id` and `chunk_bytes`), `PUT /admin/updates/uploads/{upload_id}/{name}?offset=&total=` (append a chunk), `POST /admin/updates/uploads/{upload_id}/finish` (stage as `v<version>`), `DELETE /admin/updates/uploads/{version}` (204) (`api/v1/updates.py:213-262`, `services/updates.py:928-1061`).
- **Why**: copy a release through the browser on an air-gapped host without raising a proxy body limit; an interrupted upload resumes at the offset the server reports.
- **How it works**: chunks are at most 8 MB (`CHUNK_MAX_BYTES`), files at most 1 GiB, names must match `ASSET_NAME_RE` (`SHA256SUMS`, `SHA256SUMS.sig`, `veyrs-setup.sh[.sha256]`, `veyrs-<v>-src.tar.gz[.sha256]`, `veyrs-<v>-wheels-x86_64.tar.gz[.sha256]`, since 0.56.0 `veyrs-images-<v>-amd64.tar.gz[.sha256[.sig]]`, which a native install drops when it unpacks a package, and since 0.65.0 `PATCH_FROM`, the marker of a code-only package, `ASSET_NAME_RE` at `services/updates.py:113-116`). A whole `veyrs-<v>-update.tar` may also be uploaded and is expanded (`BUNDLE_RE`, `services/updates.py:127`). `offset` must equal the bytes already received. `finish` requires every announced file to be complete, exactly one source tarball, and that all files belong to the same version; it replaces an existing staged copy and runs advisory verification. Abandoned incoming directories older than 24 h are removed at the next start. Nothing uploaded is trusted: the root updater copies and verifies again. The wheels file is optional (0.42.5): without it the updater checks, before the backup, that the installed virtualenv already satisfies the new `requirements.txt` (`pip --dry-run --no-index`), and refuses naming the file otherwise.
- **Errors**: 413 chunk larger than 8 MB (by `Content-Length`), 409 for any `UploadError` (bad name, wrong offset `expected offset N`, more bytes than announced, incomplete file, wrong file set, unknown or expired upload), 404 `no uploaded copy of <version>` on delete, 403.
- **Data**: files under `VEYRS_UPDATE_UPLOAD_DIR` (default `<install>/var/update-uploads`); audit rows `software.update.uploaded`, `software.update.upload_deleted`.
- **Status**: Implemented (`tests/test_phase52_updates.py`).

## Feature: console updates on Docker (0.56.0)

- **What**: on a Docker install the Software update page can apply an uploaded `veyrs-<v>-update.tar` (or its loose files) like a native install does.
- **Why**: the API runs in a container with no Docker socket and no root, by design; it can still ask, and a root process on the host does the work.
- **How it works**: `veyrs-setup.sh` (`install_docker_updater`, every Docker install or update) creates `/opt/veyrs-docker/updates/{requests,uploads}` (owned by the api uid 10001) and `status/` (root), adds `docker/compose.updates.yaml` to `VEYRS_COMPOSE_OVERLAYS` (it bind-mounts that directory into the api and sets `VEYRS_UPDATE_SPOOL`, `_STATUS_DIR`, `_UPLOAD_DIR`), installs `veyrs-docker-updater.path` / `.service` and writes the marker `status/host-updater`. The console offers the copy only when that marker exists (`host_updater_installed`), the copy is an upload, complete, newer, signed or `host` (0.56.2: the api image cannot check a signature itself, so `cannot_verify` reads as checked by the host), and carries either `veyrs-images-<v>-amd64.tar.gz` with its `.sha256` and `.sha256.sig`, or (0.65.1) the `PATCH_FROM` of a small code-only package (`_can_apply_local`, `services/updates.py:882-914`). The root `scripts/veyrs-docker-updater.sh` claims the request (moved out of the spool first), refuses a non-upload source or a target not newer than the INSTALLED tree, copies only regular files with release names into a root-only directory (a symlink or a stray file refuses the run), verifies `SHA256SUMS.sig` with the installed `scripts/verify-release.sh` and `release/allowed_signers`, verifies the signature of the image checksum (the images are not in `SHA256SUMS`), then runs the installed `scripts/veyrs-offline-update.sh --docker` beside the verified files (backup, `veyrs-setup.sh --images`, `/healthz`). With a code-only package (0.65.0) `scripts/veyrs-offline-update.sh` (what the package's `update.sh` runs) builds the new images on the host from the installed ones and the signed source, with no network; it refuses, changing nothing, when the Python packages change, the installed version is older than `PATCH_FROM`, or the images did not come from an offline bundle (`scripts/veyrs-offline-update.sh:127-149`). Since 0.72.1 it makes the build tree world-readable before building, so a host with umask 077 no longer produces images the service accounts cannot read. Steps go to `status/<id>.json`, output to `status/<id>.log`. Since 0.57.0 the same spool also carries `kind: publish_https` requests from Settings → Web certificate (publish the HTTPS port on the host; see functional/web-certificate.md): the updater handles them in `publish_https`, marks their status file with `"kind": "publish_https"`, and Recent updates leaves them out.
- **Exceptional**: an install older than 0.56.0 has no host updater: reach 0.56.0 with `update.sh` first. The image checksum signature `.sha256.sig` is made with the release key by `scripts/publish-images.sh`. `IMAGE_DIGESTS` does not belong in the package: an installed updater refuses file names it does not know, and the bundle needs no registry. `VEYRS_COMPOSE_OVERLAYS` is no longer read as "external database" by itself; only `compose.external-db.yaml` in it is.
- **Status**: Implemented (`tests/test_docker_web_update.py`).

## Feature: installed software inventory

- **What**: `GET /admin/system/software?refresh=` (`api/v1/system.py:22-31`, `services/software_inventory.py`). The node (host name, VEYRS version, install mode, git revision, OS, kernel, Python), the PostgreSQL and Redis servers as they report themselves (they may be on another host; the DSN host is shown without credentials), platform components (nginx, pg_dump, OpenSSL, OpenSSH, curl, git) with the version the **binary reports** and the version the **package manager** records, plus every Python distribution in the API's interpreter with `direct` (declared in `pyproject.toml`) and `locked` (pin in `requirements.txt`) flags and a drift state (`differs`, `not_in_lock`, `missing`), plus the tools reported by each enrolled agent.
- **Why**: auditors and operators need "what runs and at which version"; drift between two app nodes is how a failover serves different code.
- **How it works**: read-only by construction: fixed argv, no shell, 4 s timeouts, a missing binary is reported as not found and a version is never invented; cached 60 s (`refresh=true` bypasses); agent tools are read per organization and never cached (`agent_tools`, `:376`). Scanner binaries are deliberately not probed from the API (sandbox restriction), agents report their own.
- **Permissions**: platform administrator (versions are reconnaissance data).
- **Data**: `agents` (tools list), files and subprocess output.
- **Status**: Verified (code read). Test: `tests/test_phase53_system_inventory.py`.

## Feature: network access (firewall checklist)

- **What**: `GET /admin/system/network` (`get_network`, `api/v1/system.py:34-43`; `overview`, `services/network_requirements.py:689-703`). Returns `groups`, `destinations` (the fixed registry of outbound destinations, in seven groups: intelligence feeds, software updates, external AI providers, two-factor delivery, installation and upgrade, scan agent, optional modules), `platform` (destinations created by this installation's settings: database, Redis, mail relay, vault), `configured` (this organization's enabled ITSM, scanner and asset-source connectors, AI providers, single sign-on, RADIUS and directory servers, and the connectors configured inside optional modules that are on), `browser` and `inbound` notes. Display texts are translated to the caller's language; hosts, ports and setting names are not.
- **Why**: a firewall team asks which addresses the host must reach, on which port and what breaks if blocked.
- **How it works**: run-time rows are resolved against live settings, so a feed pointed at an internal mirror shows the mirror. Disabled connectors, and registry rows of optional modules that are off, contact nothing and are omitted (`registry`, `network_requirements.py:422`). A test (`test_every_host_in_the_code_is_accounted_for`) scans the source for host literals and fails if a host is neither in `REGISTRY` nor in `DOCUMENTATION_ONLY`, so a new outbound call cannot ship without a registry entry (`REGISTRY` and `DOCUMENTATION_ONLY`, `network_requirements.py:69`, `:370`).
- **Permissions**: platform administrator.
- **Data**: `itsm_connectors`, `scanner_connectors`, `asset_sources`, `ai_providers`, the directory, single sign-on and RADIUS settings, and the connector tables of optional modules that are on (read).
- **Status**: Verified (code read). Test: `tests/test_phase53_system_inventory.py`.

## Feature: the console notices an update (0.69.2)

The footer shows the version `/healthz` reports. A tab re-reads `/healthz` every minute and whenever it comes back into view; when the version differs from the one the page loaded with, a banner asks to reload, with a *Reload* button (`appVersion`, `frontend/console/app.js:3367-3385`). Status: Implemented.

## Support module: version comparison

`backend/veyrs/services/versions.py` compares versions with the NVD/CPE convention (numeric where both sides numeric, lexical otherwise, pre-release markers such as alpha/beta/rc sort before the bare release, `*`/`-`/empty mean any) and strips Debian/RPM epochs and distribution revisions (`compare` `:98`, `in_range` `:132`, `upstream_version` `:192`, `cpe22_to_cpe23` `:224`). It is used by the update check and, more importantly, by product-to-CVE correlation (see [findings](vulnerability-management.md) and [threat intelligence](threat-intelligence.md)). It has no routes. Status: Implemented (`tests/test_distro_version_normalisation.py`).

## Route coverage

`GET /admin/updates`, `PUT /admin/updates/git`, `PUT /admin/updates/methods`, `POST /admin/updates/apply`, `POST /admin/updates/uploads`, `PUT /admin/updates/uploads/{upload_id}/{name}`, `POST /admin/updates/uploads/{upload_id}/finish`, `DELETE /admin/updates/uploads/{version}`, `GET /admin/system/software`, `GET /admin/system/network` (10 routes).
