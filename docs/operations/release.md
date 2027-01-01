---
title: Release process
purpose: Describe how a VEYRS release is tested, sanitised, built, signed, published and verified, so a maintainer can produce one without tribal knowledge.
scope: Version bump, tests, documentation guards, public export and its guards, GitHub publication, release assets and signing, container images, post-release verification; private infrastructure details are deliberately out of scope.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [pyproject.toml, requirements-dev.txt, scripts/check-docs-links.py, backend/veyrs/config.py, scripts/test.sh, scripts/freeze-deps.sh, scripts/gen-schema-doc.py, scripts/public-export.sh, scripts/ip-guard.sh, scripts/publish-github.sh, scripts/publish-images.sh, scripts/verify-release.sh, scripts/test-publish-github.sh, scripts/test-docker-stack.sh, scripts/ci.sh, scripts/sbom.sh, scripts/osv-check.py, scripts/veyrs-offline-update.sh, scripts/veyrs-docker-updater.sh, backend/veyrs/services/updates.py, tests/test_phase55_local_update.py, docs/TESTING_GUIDE.md, release/allowed_signers, tests/test_phase24_dependencies.py, tests/test_docs_are_current.py]
related: [operations/installation.md, operations/upgrade-rollback.md, CONTRIBUTING.md, TESTING_GUIDE.md, CHANGELOG.md, troubleshooting/README.md]
---

# Release process

A release is a **sanitised derivative** of the maintainer's working tree. The working
tree is the running deployment, so it contains things that must never be public; the
public tree is produced deterministically by a script, checked by guards, and only
then published as one commit with signed assets.

```mermaid
flowchart TB
  A["Bump version in two places, update CHANGELOG"] --> B["scripts/test.sh: full suite"]
  B --> C["scripts/public-export.sh: sanitise and guard"]
  C --> D["publish-github.sh: dry run, then --update"]
  D --> P["publish-images.sh --push --digests F"]
  P --> E["VEYRS_IMAGE_DIGESTS=F publish-github.sh --release-build X.Y.Z"]
  E --> F["publish-github.sh --release X.Y.Z: sign and publish"]
  F --> G["publish-images.sh --bundle DIR --upload"]
  G --> H["verify-release.sh on a fresh download"]
```

**Legend.** Boxes are steps, in order. Every step stops the pipeline on failure;
nothing after a failed guard may be run by hand to "get past it".

## Version in two places

The version lives in `pyproject.toml` (`version = "X.Y.Z"`) **and** in
`backend/veyrs/config.py` (`Settings.version`). `/healthz`, `/metrics`
(`veyrs_build_info`) and the API title serve the second one; installers, the updater
and the image labels read the first. A release that bumps only `pyproject.toml`
reports the old number after a correct deploy.

`tests/test_phase24_dependencies.py` fails if the two differ, and
`scripts/publish-images.sh` refuses to build when they do.

Also in the same change: add the entry to `docs/CHANGELOG.md`, and regenerate the
dependency locks if `pyproject.toml` changed (`./scripts/freeze-deps.sh`, run in the
venv a node really uses; it writes `requirements.txt` and, since 0.93.0,
`requirements-dev.txt` with the test tooling split off; commit both with `pyproject.toml`).
Then run `scripts/third-party-notices.py --write` with the same venv and commit
`THIRD_PARTY_NOTICES.md`; a new base image, nuclei version or embedded asset is a row to
edit there by hand, from the component's own licence file.
`requirements.txt` is the full pinned runtime graph and is what installers use;
`requirements-dev.txt` adds what the suite needs (`-r requirements.txt` plus pytest and its
dependencies, hashed the same way); `pyproject.toml` lists direct dependencies only.

## Tests

The test tooling is in `requirements-dev.txt`, not in the production lock (0.93.0);
install it once on the node that runs the suite (`--require-hashes -r requirements-dev.txt`).

```bash
./scripts/test.sh                                   # the whole suite
./scripts/test.sh tests/test_phase46_risk_register.py
```

**Never run bare `pytest`.** What `scripts/test.sh` sets up (environment files, the test database and Redis database it insists on, rate limits, blanked outbound channels) and why is described once, in [Test strategy](../testing/strategy.md#always-scriptstestsh-never-bare-pytest).

Documentation guards run with everything else and fail a release that lets a manual
drift (`tests/test_docs_are_current.py`): the generated schema reference must match
the models (`python3 scripts/gen-schema-doc.py`, then `--check`), the database manual
must state the real table count, every setting in `config.Settings` and every CLI
command must appear in `docs/SYSTEM_MANUAL.md`, every shipped unit's `ExecStart` must
exist, and the recovery manual must warn about the row-level-security backup trap and
say to verify a dump with `pg_restore --list`. Before tagging, `scripts/ci.sh` runs the
release-gate subset in one go (shell syntax, `check-docs-refs.py` against
`tests/docs_refs_baseline.txt`, a Docs Center build with `check-docs-links.py` (which checks every
root-absolute link against the `/docs-center` prefix the tree is served under), ten guard
test files, `public-export.sh --check-only`; `--fast` skips the build and the export).
Container work has two more checks:
`tests/test_container_stack.py` (static, no daemon) and `scripts/test-docker-stack.sh`
against a running stack (privileges, cross-tenant reads returning zero rows, no
secrets in the image).

## Public export

```bash
./scripts/public-export.sh --out /tmp/veyrs-public       # builds and guards
./scripts/public-export.sh --check-only --out /tmp/veyrs-public   # re-check an earlier export
```

It copies the tracked tree (`git ls-files`) minus a denylist, rewrites internal
topology (addresses, host names, container ids, hypervisor names) into documentation
values, then **guards the result and exits non-zero if anything internal or
secret-shaped survived**. A substitution map is a best effort; the guards are the
contract. Never fix a failure by weakening a guard.

What is never exported (`EXCLUDE_GLOBS`): the credentials file, the `var/` runtime
tree (a production backup was committed there once), the deploy script, the export
script itself, and the internal implementation plan. **Any new private folder or
document set must be added to `EXCLUDE_GLOBS` before its first commit**, and no public
document may link to it: the link guard below fails on a link that leaves the export.

| Guard | Fails when |
|---|---|
| topology | an internal host name, container id or hypervisor name survives (the licensor's name is matched only as a host name) |
| addresses (`scripts/ip-guard.sh`) | any IPv4 literal is outside a deny-by-default allowlist: loopback, RFC 5737 documentation ranges, the benchmarking range used by the exporter, netmasks, public resolvers, the RFC 1918 block definitions with their prefix length, and the Docker stack defaults. rc 0 clean, 1 findings, 2 the guard itself failed, which must be treated as failure. It is a deliberately different implementation from the exporter's own renumbering pass, so one shared bug cannot blind both |
| credentials | secret-shaped patterns, except documented fake literals |
| excluded files | any `EXCLUDE_GLOBS` entry is present |
| binaries | a file whose MIME type is not text, JSON, image or JavaScript (no dumps or archives). `font/woff2` is accepted only under `frontend/console/fonts/` (`scripts/public-export.sh:533-535`); a font anywhere else fails |
| documentation links | a relative Markdown link points outside the export; a document written but never `git add`ed is invisible to the exporter, so the manual would ship while its appendix does not |
| Gitea URL shapes | a rewritten `/src/branch/` or `/raw/branch/` path appears under `github.com` |
| licence | `LICENSE` is missing or is not the Elastic License 2.0 with its hosted-service limitation |

The licence file is exempt from substitution by design. See
[Troubleshooting](../troubleshooting/README.md#the-public-export-guard-fails) when a
guard fails.

## Publish to GitHub

`scripts/publish-github.sh` publishes the **exported** tree as a repository with
**one derived commit**; the internal history never leaves, because it carries a
plaintext credential and a database dump in earlier commits. It does not touch the
internal remote.

```bash
./scripts/publish-github.sh                 # dry run: export, verify, publish nothing
./scripts/publish-github.sh --publish       # create the repository (fails if it exists)
./scripts/publish-github.sh --update        # replace the derived commit of an existing repository (guarded force-push; idempotent if the remote already holds exactly this tree)
```

| Variable | Default | Meaning |
|---|---|---|
| `REPO` | the project's public repository | destination `<owner>/<name>` |
| `VIS` | `public` | visibility |
| `OUT` | `/tmp/veyrs-public` | the exported tree |
| `ASSETS` | `$OUT.assets` | release assets directory |
| `GH_TOKEN` | none | token for the REST path when `gh` is not installed or `USE_GH=no` |
| `PUB_NAME`, `PUB_EMAIL` | maintainer name, noreply address | author of the public commit and tag; `PUB_EMAIL` **must** be a `users.noreply.github.com` address or the script refuses, because the exporter sanitises files, not git metadata |

The token travels in a 0600 header file and in git's environment, never in argv or a
URL.

## Build, sign and publish the release assets

The container images go to the registry **first**: their digests exist only then, and
the signature over `SHA256SUMS` must cover them.

```bash
GH_TOKEN=<token> ./scripts/publish-images.sh --push --digests ./digests [--latest]
export VEYRS_IMAGE_DIGESTS=$PWD/digests
./scripts/publish-github.sh --release-build X.Y.Z   # build and verify the assets from the exported tree
./scripts/publish-github.sh --release X.Y.Z         # re-verify, SIGN, tag vX.Y.Z, create or update the release
```

`--release-build` writes into `ASSETS`: `veyrs-setup.sh` (taken from the **exported**
tree, not the checkout), `veyrs-X.Y.Z-src.tar.gz` (a reproducible tarball from the
exported tree: fixed order, owner 0, fixed mtime from `SOURCE_DATE_EPOCH` or the commit
time, `gzip -n`), `veyrs-X.Y.Z-wheels-x86_64.tar.gz` (the pinned wheels for CPython
3.11 to 3.13, fetched from PyPI by default; `VEYRS_WHEELS=skip` or a directory
changes that), a `.sha256` for each, `IMAGE_DIGESTS` (the three images of this version
with their digests, from `VEYRS_IMAGE_DIGESTS`; required, or `skip` to publish a release
whose images installers can only pull by tag), and `SHA256SUMS` over all of them. It verifies
that the wheelhouse holds only wheels and resolves `requirements.txt` offline.

`--release` signs `SHA256SUMS` with `ssh-keygen -Y sign -n veyrs-release`, producing
`SHA256SUMS.sig`, and **proves the signature against `release/allowed_signers`
before anything is uploaded**: a release signed by a key the installers do not trust
would be refused by every one of them.

| Variable | Meaning |
|---|---|
| `VEYRS_RELEASE_SIGNING_KEY` | **path** to the OpenSSH ed25519 private key (never its contents); the file must not be readable by group or other, and must have no passphrase for a non-interactive run |
| `VEYRS_RELEASE_ALLOWED_SIGNERS` | public key(s) to self-verify against; default `release/allowed_signers` |

`--unsigned` publishes without a signature and is refused unless named: an unsigned
release is one `veyrs-setup.sh` will not install without
`--allow-unsigned`. Re-running `--release` replaces assets; it never duplicates them.
The private key is the trust root of every installation: keep it off build hosts that
other people can use, and if it is ever exposed, rotate `release/allowed_signers`, the
copy embedded in `veyrs-setup.sh` (a test fails if the two differ) and re-sign.

## Container images

```bash
./scripts/publish-images.sh                                  # build and verify; publish nothing
GH_TOKEN=<token> ./scripts/publish-images.sh --push --digests ./digests [--latest]   # before --release-build
GH_TOKEN=<token> VEYRS_RELEASE_SIGNING_KEY=<path> \
    ./scripts/publish-images.sh --bundle ./out --upload      # after --release
```

Requires `docker` with `buildx` and `jq`, and a **committed** tree (images are built
from a commit so they can be traced; the tree must be clean). It builds from a
sanitised export, never the working tree, for `linux/amd64`: `veyrs`
(api, init and workers), `veyrs-console` and `veyrs-agent`, tagged with the version
(and `latest` only with `--latest`, for the newest release).

Every step measures the thing just produced: version and revision labels on all
three images; the user id each image runs as (api and agent 10001, console 101, none
root); no IPv4 outside the public allowlist inside any image; no `.env`,
`.bootstrap-credentials`, dumps or `.git` in the api image; the application imports and
reports the version; `nginx -t` passes in the console as uid 101 on a read-only root;
nuclei runs in the agent image; after the push, the registry's digest equals the one
pushed and an **anonymous** client can pull each image (a package pushed from a
personal account starts private, and looks published from the pushing account);
`--bundle` writes `veyrs-images-X.Y.Z-amd64.tar.gz` (api, console, postgres and redis,
the last two pinned by digest in `docker/compose.yaml`), its `.sha256` and, with
`VEYRS_RELEASE_SIGNING_KEY`, its `.sha256.sig`, proven against `release/allowed_signers`;
`--upload` needs the key and attaches the three to the release, which must already exist.
The bundle is not covered by `SHA256SUMS`, so `veyrs-docker.sh load`,
`veyrs-setup.sh --images` and the host's `veyrs-docker-updater` each check that signature
(namespace `veyrs-release`, principal `release@veyrs`) and refuse a bundle without it.

**The offline update package.** `veyrs-X.Y.Z-update.tar` is assembled outside this
repository: no script under `scripts/` writes it, and the scripts here are its
consumers. Its layout is what they accept: the release assets (`SHA256SUMS`,
`SHA256SUMS.sig`, `veyrs-setup.sh` and its `.sha256`, `veyrs-X.Y.Z-src.tar.gz`,
optionally `veyrs-X.Y.Z-wheels-x86_64.tar.gz`, each with its `.sha256`), `update.sh`
(a copy of `scripts/veyrs-offline-update.sh`) and, for Docker, either the image bundle
with its `.sha256` and `.sha256.sig` or, in the small code-only package (0.65.0), a
`PATCH_FROM` file naming the oldest release whose images it still fits. The console's
upload accepts only those names (`ASSET_NAME_RE`, `backend/veyrs/services/updates.py:108-111`;
the same list on the Docker host, `scripts/veyrs-docker-updater.sh:255`), and
`tests/test_phase55_local_update.py` builds a package with that layout to test the
upload. Do not add `IMAGE_DIGESTS` to it: an installed updater refuses a name it does not
know. Copy `scripts/veyrs-offline-update.sh` in as `update.sh` when you assemble one.

`GH_TOKEN` is read from the environment only and handed to `docker login` on stdin
and to curl through a 0600 header file, in a throw-away `DOCKER_CONFIG`.

## Verify the published release

On a host that has never seen the release, with the public key from the repository
(not from the release):

```bash
mkdir /tmp/verify && cd /tmp/verify
GH=https://github.com/<owner>/veyrs; V=<X.Y.Z>
for f in veyrs-setup.sh SHA256SUMS SHA256SUMS.sig IMAGE_DIGESTS veyrs-$V-src.tar.gz veyrs-$V-wheels-x86_64.tar.gz; do
  curl -fsSLO $GH/releases/download/v$V/$f
done
curl -fsSLo allowed_signers https://raw.githubusercontent.com/<owner>/veyrs/main/release/allowed_signers
/path/to/checkout/scripts/verify-release.sh --allowed-signers allowed_signers .    # exit 0
sudo bash veyrs-setup.sh --check
xargs -n1 docker pull < IMAGE_DIGESTS         # anonymous: run it from a host with no docker login
```

Then upgrade a non-production installation with the new release
([Upgrade and rollback](upgrade-rollback.md)). The release notes the script writes
repeat the verification commands and the `SHA256SUMS` contents.

## Test harnesses for the release tooling

| Harness | Covers |
|---|---|
| `scripts/test-publish-github.sh` | `--publish`, `--update` and the release on both the `gh` and REST paths, against stubs and a local bare repository; it never touches GitHub. `SCRIPT=` runs it against a mutated copy to check that the guards bite |
| `scripts/test-docker-stack.sh` | a running bundled stack: privileges, FORCE-RLS count, cross-tenant isolation, login replay, no secrets in the image |
| `scripts/test-setup-docker.sh` | the guided installer's Docker mode |
| `scripts/ci.sh [--fast]` | the release gate in one run: shell syntax of every shipped script, `check-docs-refs.py`, a Docs Center build with `check-docs-links.py`, ten guard test files, `public-export.sh --check-only` |

Two supply-chain helpers are run by hand, standard library only: `scripts/sbom.sh`
writes a CycloneDX 1.5 SBOM of `requirements.txt` (list it in `SHA256SUMS` to have it
signed with the release), and `scripts/osv-check.py` checks every pin against the OSV
database (exit 1 on an advisory, 2 when the service cannot be reached).

## Manual checks before tagging

Two checks are procedures, not scripts, and are done by the maintainer
([Testing guide](../TESTING_GUIDE.md)):

- **Mutation proof of every regression test.** For each bug fix in the release, revert
  the fix or break the invariant, run the test, and see it fail for the right reason,
  then restore it ([Testing guide, Bug fixes](../TESTING_GUIDE.md#bug-fixes-regression-test-and-mutation-proof)).
  No mutation-testing tool is part of the repository; `scripts/test-publish-github.sh`
  is the one harness built for it (`SCRIPT=` runs it against a deliberately broken copy
  of `publish-github.sh`).
- **Console verification in a headless browser.** The test suite reads the console's
  source and runs a few of its functions under Node; it does not drive a browser. A
  console change is checked by a screenshot walk of every view and a create-and-delete
  interaction in headless Chromium over the DevTools protocol. The repository contains
  no browser script; the method, selectors and view list are in
  [Testing guide, Console verification](../TESTING_GUIDE.md#console-verification-in-a-headless-browser).

## Sources

- `pyproject.toml`, `backend/veyrs/config.py`, `tests/test_phase24_dependencies.py`
- `scripts/test.sh`, `scripts/freeze-deps.sh`, `scripts/gen-schema-doc.py`
- `scripts/public-export.sh` (header, `EXCLUDE_GLOBS`, guards), `scripts/ip-guard.sh`
- `scripts/publish-github.sh` (usage, `build_release_assets`, `sign_release_assets`), `scripts/publish-images.sh`, `scripts/verify-release.sh`
- `scripts/ci.sh`, `scripts/sbom.sh`, `scripts/osv-check.py`, `scripts/test-publish-github.sh`
- `scripts/veyrs-offline-update.sh`, `scripts/veyrs-docker-updater.sh`, `backend/veyrs/services/updates.py` (`ASSET_NAME_RE`), `tests/test_phase55_local_update.py`
