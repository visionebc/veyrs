---
title: Upgrade, rollback and restart
purpose: Give the procedures to move a VEYRS installation to a new version, prove it landed, restart services safely and go back when an upgrade fails.
scope: Native installs (guided, git deploy, in-product update), Docker installs, the schema step, verification, rollback and restart; installing from nothing and backup mechanics are in other documents.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [veyrs-setup.sh, site/build.py, infrastructure/nginx-veyrs-web.conf, install.sh, scripts/veyrs-updater.sh, scripts/verify-release.sh, backend/veyrs/api/v1/updates.py, backend/veyrs/cli.py, backend/veyrs/main.py, backend/veyrs/config.py, infrastructure/systemd/veyrs-api.service, infrastructure/systemd/veyrs-updater.path, infrastructure/systemd/veyrs-updater.service, infrastructure/systemd/veyrs-docker-updater.path, infrastructure/systemd/veyrs-docker-updater.service, scripts/veyrs-docker-updater.sh, scripts/veyrs-offline-update.sh, scripts/publish-sites.sh, backend/veyrs/services/updates.py, docker/compose.updates.yaml, docker/veyrs-docker.sh, docker/init.sh]
related: [operations/README.md, operations/installation.md, operations/backup-dr.md, operations/monitoring.md, DEPLOYMENT.md, DATABASE.md, troubleshooting/README.md]
---

# Upgrade, rollback and restart

## Rules that every upgrade follows

1. **Back up first.** A failed upgrade does not roll itself back ([Rollback](#rollback)). The updater refuses to run without a backup arranged for exactly this reason.
2. **Run `init-db`, never `sync-schema`, after the code lands.** VEYRS has no migration tool (`migrations/` holds a placeholder). `init-db` creates missing tables and reconciles columns; `sync-schema` only adds columns, indexes and foreign keys to tables that already exist and prints `0 columns added` on a database missing a release's new tables ([Schema step](#the-schema-step)). Skipping it produces `UndefinedTable` 500s on exactly the new endpoints while `/healthz` stays green: on the first VEYRS deployment `/compliance/frameworks` and `/ai/capabilities` failed that way.
3. **Refresh the console copy.** nginx serves `/var/www/veyrs-console`, a *copy* of `frontend/console/`. Skip it and the node runs the new API behind the old UI while every surface answers 200: one production installation served the 0.22.0 console (`app.js?v=16`) against a 0.25.0 API for a day after its upgrade.
4. **The version lives in two places**, `pyproject.toml` and `config.Settings.version`; `/healthz` reports the second. A release where they differ reports the old number after a correct deploy ([Release](release.md#version-in-two-places)).
5. **Verify with artefacts, not status codes** ([Verification](#verification)).

```mermaid
flowchart LR
  B["Backup"] --> C["Code lands"]
  C --> P["pip install -r requirements.txt"]
  P --> S["veyrs init-db"]
  S --> U["Refresh console copy"]
  U --> R["Restart veyrs-api"]
  R --> V["Verify healthz, readyz, new endpoint"]
  V -->|"fails"| RB["Rollback"]
```

**Legend.** Boxes are steps in order; the arrow from Verify shows the only exit to rollback. The guided installer and the in-product updater perform all of these steps; a git deploy performs them by hand.

## Native: guided update (`veyrs-setup.sh`)

The supported way for an installation made by `veyrs-setup.sh` or `install.sh` from a release tree.

```bash
# On the application node, as root. Verify the release first (Installation, Step 1).
sudo bash veyrs-setup.sh --version <X.Y.Z>              # interactive: choose "update"
sudo SETUP_EXISTING=update SETUP_MODE=native bash veyrs-setup.sh --yes \
     --source ./veyrs-<X.Y.Z>-src.tar.gz                # unattended, offline
```

What it does to an existing native install (`place_native_tree`, `install_native`):

- reads the database URL, public URL and environment from `/opt/veyrs/.env`; **keeps** `.env`, `var/` and `venv/`, and never touches the administrator password (it checks whether the administrator exists and skips the bootstrap);
- copies the new tree over `/opt/veyrs` and deletes files the previous release shipped and this one does not, using the manifest `.setup-manifest` written by the previous run, so nothing you added is removed;
- refuses to run over a **git checkout** (`/opt/veyrs/.git`): update that with git;
- re-runs `install.sh --unattended`, which installs requirements (from the release wheelhouse when present), runs `init-db` and `check`, rewrites the units, copies the console files, reloads nginx and verifies;
- leaves a timer that you disabled **disabled** (the intel timer is a singleton on multi-node installs);
- checks `/readyz` and the console at the end.

**Offline hosts (0.42.1 and later).** With the wheelhouse beside the tarball, the update needs neither PyPI nor GitHub, and the operating-system repositories are optional: when they cannot be refreshed, `install.sh` checks that every required package is already installed and continues (a missing package still stops it, by name). Docker installs update offline with `--images veyrs-images-<X.Y.Z>-amd64.tar.gz`.

Do this node by node on a multi-node installation, and run it on the node that owns the database migration first ([Multi-node](#multi-node-rolling-upgrade)).

## Native: git-checkout deploy

For installations whose `/opt/veyrs` is a git checkout (the operator's own environment). The in-product updater refuses these by design ("managed by git deploy").

```bash
# On each application node, as root. Replace <sha> with the FULL commit you tested.
cd /opt/veyrs
git status --porcelain                  # must be empty; deploy from clean trees only
git fetch -q origin && git merge --ff-only <sha>
venv/bin/pip install -r requirements.txt
# On ONE node per upgrade (the database is shared). init-db is idempotent:
(cd /opt/veyrs/backend && set -a && . ../.env && set +a && PYTHONPATH=. ../venv/bin/python -m veyrs init-db)
# Console copy, ALWAYS (whole frontend/console/ with fonts, plus the brand files under static/, swapped atomically):
scripts/publish-sites.sh --only console
# Docs Center, on every node that serves it (prints a fingerprint to compare between nodes):
#   scripts/publish-sites.sh --only docs
systemctl restart veyrs-api
timeout 60 bash -c 'until curl -sfo /dev/null http://127.0.0.1:8000/readyz; do sleep 1; done' \
  && curl -s http://127.0.0.1:8000/healthz || journalctl -u veyrs-api -n 40 --no-pager
```

The Docs Center is a tree of its own (`/var/www/veyrs`, served under `/docs-center/` of the
console host); `publish-sites.sh --only docs` rebuilds and swaps it, and the fingerprints it
prints are compared between the nodes
([Services](services.md#documentation-and-product-sites)).

### Multi-node rolling upgrade

With two application nodes behind a proxy, upgrade one at a time. The upstream
proxy marks a stopped node down after a couple of failed connections and sends
traffic to the other (`HIGH_AVAILABILITY.md`, "What is protected").

1. Node 1: deploy with `init-db` (additive changes are compatible with the code still running on node 2).
2. Verify node 1 ([Verification](#verification)).
3. Node 2: deploy **without** `init-db`; verify.
4. Compare `git rev-parse HEAD` on both nodes and `md5sum` of the console files.

Both nodes must share `VEYRS_SECRET_KEY` and `VEYRS_ENCRYPTION_KEY`; rotating the
signing secret on one node rejects tokens issued by the other.

## In-product update

Settings, Administration, Platform, **Software update** (platform administrators only; API keys never
qualify) shows the installed and latest versions, whether the release is signed,
the install mode and the history of updater runs. Native installs made by the
installer can apply a signed release from three sources: the public release
(`release`), files uploaded in the console (`upload`) or a local directory such as
a USB disk (`local`, `VEYRS_UPDATE_LOCAL_DIR`), or (0.43.0) the tag `v<X.Y.Z>` of a git
repository (`git`).

**Update method.** *Settings → Software update → Update method* chooses what this
installation accepts: *Signed packages only*, *Git repository only* or *Both* (the
default until somebody chooses; `PUT /api/v1/admin/updates/methods`, audited
`software.update.method_changed`, stored installation-wide in `installation_settings`).
A source the method excludes stays visible but is not applicable, with the reason.

**From a git repository.** Since 0.44.0 a platform administrator sets the repository
in the console (*Software update → From the git repository*: URL and access token;
`PUT /api/v1/admin/updates/git`, audited
`software.update.git_source_changed`, stored in `installation_settings` key
`update.git` with the token sealed). This is for the customer who clones our
repository, reviews it, tags it in their own pipeline and updates from their copy.
Whoever sets it chooses code the host installs as root, so the console accepts only
`https://` and `ssh://` (or `user@host:path`) URLs, never `file://`, `ext::` or a host
starting with `-`; the root updater checks the URL again and lets git use only those
transports for it; and a tag from a console repository is installed **only** if
its signature (`git verify-tag`, `gpg.format=ssh`) verifies against signers the host
controls: `VEYRS_UPDATE_GIT_ALLOWED_SIGNERS` in `.env`, else the installed
`release/allowed_signers`. The console cannot set or widen the signers (a request
with `allowed_signers` is refused with 409; signers stored by an older version are
ignored), so choosing the repository does not let an administrator vouch for it.
List your pipeline's signing key in a file under `/etc` and point
`VEYRS_UPDATE_GIT_ALLOWED_SIGNERS` at it. The root updater reads the console's repository through the installed
code (`veyrs update-git-source`, base64 lines only). The host owner can pin the
repository instead: `VEYRS_UPDATE_GIT_URL` in `.env` wins and locks the console field
(https://, ssh:// or file://), with `VEYRS_UPDATE_GIT_TOKEN` for a private one (sent as the HTTP Basic
password through `GIT_CONFIG_*`, never in the URL or on a command line),
`VEYRS_UPDATE_GIT_CA_FILE` for a privately signed server and
`VEYRS_UPDATE_GIT_ALLOWED_SIGNERS` (an OpenSSH allowed_signers file) with the key that
signs its tags. Since 0.122 a pinned repository needs signed tags too: without a signers
file its tags are checked against the installed `release/allowed_signers`, which holds only
the key of our release files, so your own tags are refused. To go on installing unsigned
tags of the pinned repository, set `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1` in `.env`; whoever
can push a tag there then runs code as root on this host. The API lists the `vX.Y.Z` tags with
`git ls-remote` (cached for an hour) and offers the newest one when it is newer
than the installed version. The updater clones that tag (`--depth 1`), checks that
its `pyproject.toml` declares the same version and that it is a VEYRS tree, checks
the tag signature (always, except for a `.env`-pinned repository with
`VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1`), removes the clone's `.git` (so the result
stays a native install, not a checkout), runs the backup and the tree's own
`veyrs-setup.sh --source <tree>`. There is no wheelhouse on this path: the Python
packages come from PyPI or your package index unless the installed virtualenv
already holds them. For a `.env`-pinned repository without signers, the trust is
the repository the host owner configured and its TLS certificate, not the release key: a signed package remains the
stronger guarantee. A git checkout (`.git` in the install root) refuses both methods; a Docker installation refuses the git method and the public-release download, and accepts only an **uploaded** package (see [Docker](#docker)).

| Endpoint (platform administrator) | Purpose |
|---|---|
| `GET /api/v1/admin/updates` | installed version, latest release, `can_apply` and the reason when false, history; `?refresh=true` bypasses the one-hour cache |
| `POST /api/v1/admin/updates/apply` | records the request in the audit trail and drops one JSON file into the spool; returns 202. The API does nothing else. `source`: `release`, `upload`, `local` or `git` |
| `PUT /api/v1/admin/updates/git` | `{"url", "token", "clear_token"}`; a non-empty `allowed_signers` is refused (signers are host-only); refused while `.env` pins the repository; the token is never returned |
| `PUT /api/v1/admin/updates/methods` | `{"method": "packages" \| "git" \| "both"}` |
| `POST /api/v1/admin/updates/uploads`, `PUT .../uploads/{upload_id}/{name}`, `POST .../uploads/{upload_id}/finish`, `DELETE .../uploads/{version}` | stage a release uploaded from a laptop |

`can_apply` is false, with the reason in the response, for a git checkout, a
Docker install for any source other than an uploaded package (`services/updates._can_apply_local`), or when there is no newer release. Set `VEYRS_UPDATE_URL=` (empty) on an
air-gapped node: no check leaves the host.

**The self-update units.** The API runs sandboxed and cannot write its own tree, so the
work is split. Native: `install.sh` creates the spool `/var/lib/veyrs/update-requests`
(`root:veyrs`, 0770) and `/var/lib/veyrs/update-status`, installs
`veyrs-updater.path` and `veyrs-updater.service` and enables the `.path` unit on every
run; the `.path` (`PathExistsGlob=/var/lib/veyrs/update-requests/*.json`) starts the root
oneshot `.service` (`TimeoutStartSec=3h`, loads `.env` and `/etc/veyrs/backup.env`)
when a request appears, and nothing runs otherwise. Docker: `veyrs-setup.sh`
(`install_docker_updater`) creates `/opt/veyrs-docker/updates/{requests,uploads,status}`,
adds `docker/compose.updates.yaml` to the stack's overlays, installs
`veyrs-docker-updater.path` and `.service` and enables the `.path`
(`PathExistsGlob=/opt/veyrs-docker/updates/requests/request-*.json`); a git-checkout
install has neither.

The root half is `scripts/veyrs-updater.sh`, started by `veyrs-updater.path`:

| Step | What it does and what stops it |
|---|---|
| request | reads one small JSON (target version, source keyword, who asked); malformed is refused |
| preflight | refuses a git checkout, a container, a target not newer than the installed version, and **no backup arranged**. Since 0.42.4 a database on this host is a backup arrangement by itself: with no `VEYRS_UPDATE_PRE_HOOK`, `BACKUP_DSN` or `VEYRS_UPDATE_SKIP_BACKUP=1`, the updater runs `scripts/backup.sh` (`services/updates.default_backup_hook`); a remote database with none of them is still refused |
| download | `SHA256SUMS`, `SHA256SUMS.sig`, `veyrs-setup.sh`, the source tarball and, if listed, the wheelhouse; missing signature is refused. Since 0.42.5 an uploaded or local copy without `veyrs-<v>-wheels-x86_64.tar.gz` is accepted when `pip --dry-run --no-index` shows the installed virtualenv already holds every pinned package; otherwise it is refused and names the file. Since 0.55.2 the console also accepts the whole `veyrs-<v>-update.tar` package and copies out only the release assets |
| verify | `scripts/verify-release.sh` of the **installed** tree with the **installed** `release/allowed_signers`; unsigned (3), bad signature (4), mismatch (5) or cannot verify (6) stop it before anything is touched; the tarball must declare the requested version |
| backup | runs `VEYRS_UPDATE_PRE_HOOK` (an absolute path, owned by root, not group or other writable, outside `var/` and the spool); a failing hook stops the update with nothing changed |
| install | the verified `veyrs-setup.sh --yes --version <target> --source <tarball>` with `SETUP_EXISTING=update` |
| health | within 180 s `/healthz` must report the target version and `/readyz` must answer 200 |

Each run writes `/var/lib/veyrs/update-status/<id>.json` (steps with name, ok,
detail, time) and `<id>.log`; the console shows the history and the last 20 are kept.
The request file is removed whatever the outcome, so a failure does not loop.

```bash
# Local database: nothing to configure since 0.42.4 (backup.sh is the default hook).
# Your own hook instead:
# echo 'VEYRS_UPDATE_PRE_HOOK=/path/to/your-hook' >> /opt/veyrs/.env
systemctl status veyrs-updater.path        # active (waiting)
# Watch a run:
ls -t /var/lib/veyrs/update-status/ | head -3
journalctl -u veyrs-updater -n 50 --no-pager
```

> [!WARNING]
> `scripts/backup.sh` dumps the **local** database. With the database on another
> host it exits with an error unless `BACKUP_DSN` names a superuser or `BYPASSRLS`
> role there. Since 0.41.0 the updater supports that topology without a wrapper:
> when `VEYRS_UPDATE_PRE_HOOK` is unset and `BACKUP_DSN` is set, the backup step runs
> `scripts/backup.sh` with it. Put the DSN where the API cannot read it:
>
> ```bash
> install -d -m 755 /etc/veyrs
> install -m 600 /dev/null /etc/veyrs/backup.env          # root-only; veyrs-updater.service and backup.sh load it
> echo "BACKUP_DSN='postgresql://veyrs_backup:CHANGE_ME@db.example.com:5432/veyrs'" >> /etc/veyrs/backup.env
> echo 'VEYRS_UPDATE_PRE_HOOK=/opt/veyrs/scripts/backup.sh' >> /opt/veyrs/.env   # lets the console show "backup configured"
> ```
>
> `backup.sh` also refuses a dump that has fewer `TABLE DATA` entries than tables.

## Docker

A `veyrs-setup.sh` install updates with the new `veyrs-setup.sh` (`update`), a driver
install from a checkout with `backup`, `git pull` and `up` with the **same** profile flags,
and a `veyrs-setup.sh` install from 0.56.0 on also from the console through the root
`veyrs-docker-updater` on the host. All three, with the image variables and the profile
trap, are in the [Docker Compose manual §9.4](../DOCKER_COMPOSE_MANUAL.md#94-upgrading).
Back up first (`docker/veyrs-docker.sh backup`). What is specific to the release packages:

**Offline package on the host (0.42.5).** `veyrs-<v>-update.tar` carries the signed release and `update.sh` (`scripts/veyrs-offline-update.sh`; how the package is laid out: [Release](release.md#container-images)): it checks the Python-package question first, backs up the database and the tree, runs `veyrs-setup.sh` without questions and checks `/healthz`; it takes the wheels and, on Docker, the image bundle when they lie beside it.

**From the console (0.56.0+).** In the console the image bundle's signature shows as *checked by the host* (0.56.2). The first update **to** 0.56.0 is done with `update.sh`, because the host service does not exist before it.

**Small (code-only) package (0.65.0, console 0.65.1).** A package that carries `PATCH_FROM` instead of the image bundle (about 10 MB instead of about 400 MB) makes `update.sh` build the new images on the host from the installed ones and the signed source, with no network. It refuses, changing nothing, when the release changes the Python packages, when the installed images predate `PATCH_FROM`, or when they did not come from an offline bundle; those cases need the full package. From 0.65.0 or older, upload the full 0.65.1 package once, because the installed console and host updater decide. Releases 0.66.0 to 0.72.0 had a small-package defect on hosts with umask 077 (`No module named veyrs.cli` in `init`); 0.72.1 makes the build tree world-readable.

## The schema step

| Command | Creates tables | Adds columns, indexes, FKs | Binds RLS, seeds roles and catalogues | Use |
|---|---|---|---|---|
| `veyrs init-db` | yes | yes (calls `sync_columns`) | yes (`ENABLE` and `FORCE ROW LEVEL SECURITY`, policy `veyrs_tenant_isolation`) | **every deploy**, and on a new database. Idempotent |
| `veyrs sync-schema` | **no** | yes; widens a `VARCHAR` or `TEXT` only | no | a column-only reconciliation. On a database missing new tables it exits 0 having done nothing |

`sync_columns` never drops, renames or narrows anything, and refuses to add a
`NOT NULL` column without a default to a non-empty table (it prints the DDL you must
run). Destructive changes are therefore manual decisions
([DATABASE.md](../DATABASE.md)). `init-db` is also what makes a new tenant table
isolated: a table that exists without its policy leaks across tenants, which is why
a restore ends with `init-db` too.

A release that adds tables, deployed without `init-db`, produces
`UndefinedTable` 500s on exactly the new endpoints while `/healthz` stays green.

## Verification

Run on every node after the restart.

```bash
curl -s http://127.0.0.1:8000/healthz                                   # version must be the release
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/readyz   # 200
git -C /opt/veyrs rev-parse HEAD                                        # same commit on every node (git deploys)
diff -r /opt/veyrs/frontend/console /var/www/veyrs-console && echo console identical   # modules/ and fonts/ included
grep -o 'app.js?v=[0-9]*' /var/www/veyrs-console/index.html             # the cache-busting value of this release
systemctl --failed --no-legend                                          # empty
journalctl -u veyrs-api --since '5 min ago' --no-pager | grep -c '"level":"ERROR"'   # 0
```

Then call at least one endpoint the release added (a release deployed without
`init-db` fails only there), and on the node that runs it check the next tick:
`journalctl -u veyrs-intel-sync -n 30 --no-pager` shows `=== done ..., status 0`.
Console tabs left open across the update re-read `/healthz` every minute and on
focus; when the version differs they show a banner with a *Reload* button
(0.69.2), so a tab running the old console is visible rather than silent.

## Rollback

VEYRS has no down-migrations and `init-db` only adds, so **a code rollback is
safe against the upgraded schema**: older code ignores new tables and columns. The
exception is a release that required a manual change to an existing column; read the
changelog entry for the version you are leaving.

### Code only (the usual case)

```bash
# Git deploy: go back to the previous commit recorded before the deploy.
cd /opt/veyrs && git checkout --detach <previous-full-sha>
venv/bin/pip install -r requirements.txt          # only if requirements.txt differs
scripts/publish-sites.sh --only console           # the console copy of the checked-out commit
systemctl restart veyrs-api
curl -s http://127.0.0.1:8000/healthz             # the previous version
```

Take a tarball of the tree before every deploy
(`tar czf /root/veyrs-pre-<version>-$(date +%Y%m%d-%H%M%S).tgz --exclude=./veyrs/venv --exclude=./veyrs/var -C /opt veyrs`)
plus the recorded `HEAD`, so a rollback does not depend on the remote being
reachable. For a release-tree install, run `veyrs-setup.sh --source` with the
previous verified tarball and `SETUP_EXISTING=reinstall`; the guided script does not
compare versions (the in-product updater does, and refuses a target that is not
newer).

### Code and data

When the upgrade damaged data (a bad backfill, an accidental delete), restore the
pre-upgrade backup with `scripts/restore.sh` and then return the code to the matching
version ([Backup and DR](backup-dr.md#restore)). `restore.sh` ends with `init-db`, which
re-adds anything the restored schema lacks.

### Docker

`veyrs-setup.sh` keeps every previous release under `/opt/veyrs-docker/releases/`.
To go back: re-point `current` to the old release directory, set `VEYRS_IMAGE`,
`VEYRS_CONSOLE_IMAGE` and `VEYRS_AGENT_IMAGE` in `veyrs.env` to the old version tag, without the old `@sha256:...`
(offline: `veyrs-docker load` the old bundle, `VEYRS_IMAGE_SOURCE=local`), and run
`veyrs-docker up` with the same profile flags. If the database changed in a way the
old image cannot read, restore the `veyrs-docker backup` taken before the upgrade
([Backup and DR](backup-dr.md#docker)). This path is read from the scripts; it was
not run on a test host for this document.

### After a failed in-product update

Read `/var/lib/veyrs/update-status/<id>.json` (native) or the steps under Recent updates in the console (Docker, written by `veyrs-docker-updater` into the host's `updates/status/`) for the failing step. A refusal at
request, preflight, download, verify or backup changed nothing. A failure at
`install` or `health` may have left the host between versions: restore from the
pre-update backup if the API does not return, then fix the cause and queue the update
again.

## Restart procedures

| Action | Command | Effect |
|---|---|---|
| Restart the API | `systemctl restart veyrs-api` | about 2 s; in-flight requests get up to 30 s (`TimeoutStopSec`). Sessions survive if `VEYRS_SECRET_KEY` is unchanged; rate-limit windows live in Redis |
| Apply a `.env` change | `systemctl restart veyrs-api` | the environment is fixed when systemd starts the unit; `reload` (SIGHUP to uvicorn) is not a substitute for a restart after editing `.env` |
| Restart nginx | `nginx -t && systemctl reload nginx` | `reload` is graceful; `restart` drops connections |
| Restart the agent | `systemctl restart veyrs-agent` | SIGINT; a running scan is abandoned and its lease reaped by the server, then the job can run again |
| Run a feed tick now | `systemctl start veyrs-intel-sync.service` (blocks for hours on a cold corpus; add `--no-block`) | does exactly what the timer does |
| Docker, one service | `docker/veyrs-docker.sh restart api` | same config; does not re-read `.env` |
| Docker, apply `.env` | `docker/veyrs-docker.sh up --with-workers` | recreates changed containers |

Never wait on a restart with a bare `sleep`; poll:

```bash
systemctl restart veyrs-api
timeout 30 bash -c 'until curl -sfo /dev/null http://127.0.0.1:8000/readyz; do sleep 1; done' \
  && echo up || journalctl -u veyrs-api -n 40 --no-pager
```

**Boot order after a power loss.** PostgreSQL, then Redis, then `veyrs-api`, then
nginx. The API unit is ordered `After=` PostgreSQL and Redis but does not require
them, so on a split topology the API node can come up before the database node and
answer `/readyz` 503 until they return; it recovers by itself (the engine uses
`pool_pre_ping`). Docker stacks use `restart: unless-stopped`; `init` runs on `up`,
not on a reboot.

## Sources

- `veyrs-setup.sh` (`place_native_tree`, `install_native`, `install_docker`)
- `install.sh` (steps 5 to 9), `scripts/veyrs-updater.sh`, `backend/veyrs/api/v1/updates.py`
- `backend/veyrs/cli.py` (`init_db`, `sync_columns`), `backend/veyrs/db.py`
- `docker/veyrs-docker.sh`, `docker/init.sh`, `infrastructure/systemd/veyrs-api.service`
- `infrastructure/systemd/veyrs-updater.*`, `infrastructure/systemd/veyrs-docker-updater.*`, `veyrs-setup.sh` (`install_docker_updater`), `scripts/veyrs-docker-updater.sh`, `scripts/veyrs-offline-update.sh`, `backend/veyrs/services/updates.py`
