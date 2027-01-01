# VEYRS container images. Build context is the REPOSITORY ROOT, not this
# directory:
#
#   docker build -f docker/Dockerfile --target api     -t veyrs:local .
#   docker build -f docker/Dockerfile --target console -t veyrs-console:local .
#
# Normally invoked through docker/veyrs-docker.sh, which gets the context and
# the two targets right without anyone having to remember them.
#
# Python 3.11 matches the production node (3.11.2) and the interpreter
# requirements.txt was frozen against. Every pinned dependency resolves to a
# manylinux wheel on x86-64, so there is no compiler in this image on purpose:
# a build toolchain left in a runtime image is attack surface that never runs.

#
# Published builds of these targets live at ghcr.io/visionebc/veyrs,
# veyrs-console and veyrs-agent; scripts/publish-images.sh makes them.
#
# BASE IMAGES ARE PINNED BY DIGEST. A tag such as `python:3.11-slim` is a
# pointer the registry moves: the same Dockerfile built a month apart produced
# different images with nothing in the repository saying so, and
# `python:3.11-slim` itself moved from Debian 12 to Debian 13 underneath this
# file. The tag stays for the human reader; the digest is what is pulled.
# Refreshing a base is a deliberate edit here, reviewed like any other.

# ---------------------------------------------------------------------------
# api — FastAPI/uvicorn, and the same image the one-shot `init` service runs.
# ---------------------------------------------------------------------------
FROM python:3.11-slim-trixie@sha256:0dd364ba7e10242f07755449e3a3d0e35f9efd987952737b90def6709ab0c5ce AS api

# Provenance, read by `docker inspect` and by the registry. `source` is also
# what links the GHCR package to the public repository.
ARG VEYRS_VERSION=dev
ARG VEYRS_REVISION=unknown
LABEL org.opencontainers.image.title="VEYRS API" \
      org.opencontainers.image.description="VEYRS unified cybersecurity risk management - API, init and background workers" \
      org.opencontainers.image.source="https://github.com/visionebc/veyrs" \
      org.opencontainers.image.licenses="Elastic-2.0" \
      org.opencontainers.image.version="${VEYRS_VERSION}" \
      org.opencontainers.image.revision="${VEYRS_REVISION}"

# VEYRS_INSTALL_MODE tells the console's Software update tab that this is a
# container: it is replaced by the installer on the host, never self-updated.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/opt/veyrs/backend \
    VEYRS_INSTALL_MODE=docker

WORKDIR /opt/veyrs

# Dependencies first, in their own layer: requirements.txt changes far less
# often than the source, so editing a handler does not re-resolve 64 packages.
COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

# EXPLICIT copies, never `COPY . .`.
#
# This is not tidiness. The repository working tree carries `.env`,
# `.bootstrap-credentials` and `var/backups/` -- the live VEYRS_SECRET_KEY, the
# live Fernet key and a production dump. `COPY . .` bakes all three into an
# image layer, where they survive every later `rm` because layers are additive,
# and they travel to anyone the image is shared with. There is a
# `.dockerignore` at the repository root as a second line of defence, and a
# test that fails if either control is removed.
COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY backend/ ./backend/
COPY scripts/ ./scripts/
# Served by GET /agents/self/installer: what a Linux server runs to report its packages.
COPY integrations/veyrs-agent/veyrs_agent.py integrations/veyrs-agent/install-inventory.sh ./integrations/veyrs-agent/
COPY docker/entrypoint.sh docker/init.sh docker/tick.sh docker/module-worker.sh ./docker/
RUN chmod +x ./docker/entrypoint.sh ./docker/init.sh ./docker/tick.sh

# A dedicated account, NOT root.
#
# This deliberately DIFFERS from the host install, where veyrs-api.service runs
# as root and compensates with ProtectSystem=strict + ReadWritePaths. That is a
# documented limitation of the host unit, not a recommendation, and a container
# has no reason to inherit it: there is nothing outside /opt/veyrs/var this
# process ever writes.
#
# The uid is pinned. A named user whose uid drifts between rebuilds leaves the
# files in the `veyrs-var` volume owned by a number this image no longer maps,
# and the app fails to write evidence and reports -- after starting cleanly.
RUN groupadd --gid 10001 veyrs \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin veyrs \
 && mkdir -p /opt/veyrs/var \
 && chown -R 10001:10001 /opt/veyrs/var

USER 10001:10001

EXPOSE 8000

# Probes /readyz, which checks BOTH Postgres and Redis and answers 503 when
# either is down. /healthz would be wrong here: it returns 200 from a process
# that has lost its database, so the container would report healthy while
# every request 500s.
#
# No curl in this image (see above); urllib is already installed. A 503 raises
# HTTPError, which exits non-zero -- exactly what is wanted.
HEALTHCHECK --interval=10s --timeout=5s --start-period=45s --retries=6 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=4)"]

ENTRYPOINT ["/opt/veyrs/docker/entrypoint.sh"]

# ---------------------------------------------------------------------------
# docs — the Docs Center of THIS release, built from docs/ (standard library
# only, no network). Never shipped as an image: console copies its output, so
# the Documentation link works offline and always matches the installed version.
# A small update builds the same tree with docker/docs-center.Dockerfile.
# ---------------------------------------------------------------------------
FROM api AS docs
USER 0:0
# In /opt/veyrs, beside the backend/ of the api image: the pages count its parsers.
COPY docs/ ./docs/
COPY site/ ./site/
COPY frontend/console/fonts/ ./frontend/console/fonts/
RUN python3 -B site/build.py --out /docs-center --site-url "" --console-url / \
 && chmod -R u+rwX,go+rX /docs-center

# ---------------------------------------------------------------------------
# console — the operator UI, plus the same-origin /api proxy.
# ---------------------------------------------------------------------------
#
# nginx 1.28 is the STABLE branch. 1.27 was a mainline branch that ended in
# April 2025 and receives no fixes; that is what this stage shipped until
# 0.32.4.
FROM nginx:1.28-alpine@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236 AS console

ARG VEYRS_VERSION=dev
ARG VEYRS_REVISION=unknown
LABEL org.opencontainers.image.title="VEYRS Console" \
      org.opencontainers.image.description="VEYRS operator console and same-origin /api proxy" \
      org.opencontainers.image.source="https://github.com/visionebc/veyrs" \
      org.opencontainers.image.licenses="Elastic-2.0" \
      org.opencontainers.image.version="${VEYRS_VERSION}" \
      org.opencontainers.image.revision="${VEYRS_REVISION}"

# The console is three files; `/static/` is the brand directory flattened.
#
# On a host install those two live under DIFFERENT document roots and nginx
# bridges them with `alias /var/www/veyrs/static/` from the console vhost --
# which is why a console served without the documentation site present renders
# unstyled: veyrs-tokens.css defines every colour token and resolves to 404.
# Baking both into one image removes that cross-vhost dependency entirely.
COPY frontend/console/ /usr/share/nginx/html/
COPY frontend/brand/logo/ /usr/share/nginx/html/static/
COPY frontend/brand/veyrs-tokens.css /usr/share/nginx/html/static/veyrs-tokens.css
COPY --from=docs /docs-center/ /usr/share/nginx/html/docs-center/
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/licenses/veyrs/
COPY docker/console.conf /etc/nginx/conf.d/default.conf

# The web certificate (0.57.0). The nginx entrypoint runs every executable
# /docker-entrypoint.d/*.sh before nginx starts; this one starts the loop that
# copies the certificate set from the shared volume into /tmp/veyrs-tls, tests
# it with `nginx -t` and reloads (docker/console-tls-watch.sh). The volume
# directory exists in the image with the volume's ownership (tls service 10001,
# group 101 = this container, setgid), for a stack that does not attach it.
COPY docker/console-tls-watch.sh /docker-entrypoint.d/40-veyrs-tls-watch.sh
RUN chmod 755 /docker-entrypoint.d/40-veyrs-tls-watch.sh \
 && mkdir -p /etc/veyrs/tls \
 && chown 10001:101 /etc/veyrs/tls \
 && chmod 2770 /etc/veyrs/tls

# Overwriting conf.d/default.conf rather than adding a second file: the stock
# one claims default_server on :80, so a new server block that merely sits
# beside it loses on parse order and the operator gets the nginx welcome page
# from a stack that reports healthy. Measured on SATOM, 2026-08-31.

# NOT ROOT. The stock image starts its master process as uid 0 so that it can
# bind :80 and then drops the workers to `nginx`; the master stays root for the
# life of the container, in the one container that is published on the host.
# Nothing here needs it: the console listens on 8080 inside the container (the
# host side of the mapping is still VEYRS_HTTP_BIND), the pid file goes to
# /tmp, and the only directory nginx writes -- its temp/cache tree -- is
# handed to the `nginx` account (uid 101) that the base image already has.
# compose additionally mounts that tree and /tmp as tmpfs over a read-only
# root filesystem.
RUN sed -i -e '/^user[[:space:]]/d' \
           -e 's,^pid[[:space:]].*,pid /tmp/nginx.pid;,' /etc/nginx/nginx.conf \
 && chown -R 101:101 /var/cache/nginx \
 && rm -f /docker-entrypoint.d/10-listen-on-ipv6-by-default.sh

USER 101:101
# 8443 answers only while a web certificate is installed (VEYRS_HTTPS_BIND).
EXPOSE 8080 8443

HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=3 \
  CMD wget -qO /dev/null http://127.0.0.1:8080/ || exit 1

# ---------------------------------------------------------------------------
# agent — the scanner runner. OPT-IN (compose profile `agent`), never default.
#
# Built FROM api because it shares the interpreter and the dependency set, and
# because one pip resolution for two images is one pip resolution.
#
#   docker build -f docker/Dockerfile --target agent -t veyrs-agent:local .
#
# Read docker/README.md before running this. An agent is the one part of VEYRS
# that sends unsolicited traffic to other people's machines; an evaluation
# stack that arrived with one running would be scanning before its operator had
# decided what it is allowed to touch.
# ---------------------------------------------------------------------------
FROM api AS agent

# Inherits version/revision/source from the api stage; only the name differs.
LABEL org.opencontainers.image.title="VEYRS Agent" \
      org.opencontainers.image.description="VEYRS scanner runner (nuclei). Opt-in: sends traffic to the targets its allowlist names"

# Back to root for the install, and back to 10001 before the entrypoint. The
# api stage ends as uid 10001, which cannot apt-get.
USER 0:0

ARG NUCLEI_VERSION=3.11.1
ARG TARGETARCH=amd64

# Pinned AND checksummed. A scanner binary fetched over the network at build
# time with no verification is a supply-chain hole in the one component whose
# whole job is to be pointed at things and trusted about what it finds.
ARG NUCLEI_SHA256_amd64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_arm64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl unzip; \
    case "${TARGETARCH}" in \
      amd64) sha="${NUCLEI_SHA256_amd64}" ;; \
      arm64) sha="${NUCLEI_SHA256_arm64}" ;; \
      *) echo "no pinned nuclei checksum for ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    zip="nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip"; \
    curl -fsSL -o "/tmp/${zip}" \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/${zip}"; \
    echo "${sha}  /tmp/${zip}" | sha256sum -c -; \
    unzip -q "/tmp/${zip}" -d /tmp/nuclei; \
    install -m 0755 /tmp/nuclei/nuclei /usr/local/bin/nuclei; \
    install -D -m 0644 /tmp/nuclei/LICENSE.md /usr/share/licenses/nuclei/LICENSE.md; \
    rm -rf "/tmp/${zip}" /tmp/nuclei; \
    apt-get purge -y --auto-remove unzip; \
    rm -rf /var/lib/apt/lists/*; \
    nuclei -version

# The agent's own source is NOT in the api stage: the API never runs it.
COPY integrations/veyrs-agent/ ./integrations/veyrs-agent/
COPY docker/agent-entrypoint.sh ./docker/
RUN chmod +x ./docker/agent-entrypoint.sh

# A writable HOME, because nuclei keeps its config, cache and template corpus
# there. The host unit does the same with /var/lib/veyrs-agent; here the directory is owned by the unprivileged uid and
# is normally a volume, so the ~84 MB corpus survives a recreate and can be
# refreshed in place instead of being frozen into an image layer.
ENV HOME=/opt/veyrs/agent-home \
    NUCLEI_TEMPLATES=/opt/veyrs/agent-home/nuclei-templates
RUN mkdir -p "$HOME" && chown -R 10001:10001 "$HOME"

USER 10001:10001

# No HEALTHCHECK. The agent opens no port and polls outbound; the only honest
# liveness signal is the lease it holds on the server, which
# `POST /api/v1/agents/maintenance/reap` already collects. A probe that always
# passes would be decoration on the column meant to carry the alarm.
HEALTHCHECK NONE

ENTRYPOINT ["/opt/veyrs/docker/agent-entrypoint.sh"]
