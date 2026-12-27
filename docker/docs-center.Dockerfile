# Adds the Docs Center of this release to a console image that has none.
#
# Used by veyrs-setup.sh after a SMALL update, whose images are built on the
# host from the installed ones (scripts/veyrs-offline-update.sh) and not from
# docker/Dockerfile. It lives here and not in update.sh because an update from
# the console runs the update.sh of the version being REPLACED. No network:
# Python comes from the api image. Same build as stage `docs` of docker/Dockerfile.
ARG API_IMAGE
ARG CONSOLE_IMAGE
FROM ${API_IMAGE} AS docs
USER 0:0
# In /opt/veyrs, beside the backend/ of the api image: the pages count its parsers.
COPY docs/ ./docs/
COPY site/ ./site/
COPY frontend/console/fonts/ ./frontend/console/fonts/
RUN python3 -B site/build.py --out /docs-center --site-url "" --console-url / \
 && chmod -R u+rwX,go+rX /docs-center

FROM ${CONSOLE_IMAGE}
USER 0:0
# The base may already carry the pages of an older release.
RUN rm -rf /usr/share/nginx/html/docs-center
COPY --from=docs /docs-center/ /usr/share/nginx/html/docs-center/
USER 101:101
