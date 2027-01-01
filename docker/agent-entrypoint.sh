#!/usr/bin/env bash
# Scanner-agent entrypoint.
#
# The agent itself already refuses to start without VEYRS_URL,
# VEYRS_AGENT_TOKEN or a non-empty VEYRS_AGENT_ALLOW (veyrs_agent.py, main()),
# and those guards are NOT repeated here: a rule written twice is a rule that
# drifts, and the copy nobody runs by hand is the one that rots.
#
# This file exists for the one failure mode that is unique to a container.
set -uo pipefail

TEMPLATES="${NUCLEI_TEMPLATES:-/opt/veyrs/agent-home/nuclei-templates}"
export HOME="${HOME:-/opt/veyrs/agent-home}"

# ===========================================================================
# A nuclei with no templates SCANS CLEAN. It does not error.
# ===========================================================================
# The host unit (veyrs-agent.service) refuses to start without templates for the
# same reason. In a container the trap is this one: the templates live in a named
# volume, a volume starts EMPTY, and an agent that starts against an empty
# corpus reports "0 findings" for every asset it is pointed at. Nothing errors,
# the job completes, the dashboard goes green, and the platform's entire reason
# for existing has quietly stopped working.
#
# So: seed if empty, and REFUSE TO START if the seeding did not produce a
# corpus. A scanner that cannot scan must fail loudly at boot, not silently at
# every job.
# ===========================================================================
mkdir -p "$TEMPLATES"

# Same pin as backend/veyrs/services/local_scanner.py (a test compares them).
# Templates decide what the scanner sends, so the agent installs one reviewed
# version per release, checked, and not whatever is newest that day.
TEMPLATES_VERSION=10.5.5
TEMPLATES_SHA256=626b64bed58004ba2595e140a4aab5f27da2276177afd35382ecedfee2eaf342
CONFIG="$HOME/.config/nuclei"

count_templates() { find "$TEMPLATES" -name '*.yaml' -type f 2>/dev/null | head -200 | wc -l; }
# The version as nuclei records it, by this script or by a manual update. Empty for a
# corpus the operator mounted: that one is never touched.
installed_version() {
    sed -n 's/.*"nuclei-templates-version": *"v\{0,1\}\([0-9.]*\)".*/\1/p' "$CONFIG/.templates-config.json" 2>/dev/null | head -1
}
older() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]; }

seed_templates() {
    # In the volume, not in /tmp: that is a small tmpfs. Not baked into the image
    # either: an update by hand has to survive a recreate.
    local new="$HOME/.templates.new" rc=0
    rm -rf "$new"; mkdir -p "$new" "$CONFIG"
    curl -fsSL --retry 3 --connect-timeout 20 -o "$new/t.zip" \
        "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${TEMPLATES_VERSION}.zip" \
        && echo "${TEMPLATES_SHA256}  $new/t.zip" | sha256sum -c - \
        && python -I -m zipfile -e "$new/t.zip" "$new/x" \
        && cp -R "$new/x/nuclei-templates-${TEMPLATES_VERSION}/." "$TEMPLATES/" \
        && cp "$TEMPLATES/.nuclei-ignore" "$CONFIG/.nuclei-ignore" \
        && printf '{"nuclei-templates-directory":"%s","nuclei-templates-version":"v%s"}\n' \
               "$TEMPLATES" "$TEMPLATES_VERSION" >"$CONFIG/.templates-config.json" || rc=1
    rm -rf "$new"
    return "$rc"
}

have="$(installed_version)"
if [ "$(count_templates)" -lt 100 ] || { [ -n "$have" ] && older "$have" "$TEMPLATES_VERSION"; }; then
    echo "veyrs-agent: installing nuclei templates ${TEMPLATES_VERSION} (installed: ${have:-none})"
    seed_templates \
        || echo "veyrs-agent: nuclei templates ${TEMPLATES_VERSION} could not be downloaded or do not match their SHA-256" >&2
fi

# nuclei replaces its templates with the newest ones at the start of ANY scan. Exported
# here and not set in the image, so `docker exec ... nuclei -update-templates` (an
# operator's decision) still works.
export DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true

if [ "$(count_templates)" -lt 100 ]; then
    cat >&2 <<EOF
veyrs-agent: refusing to start.

  No nuclei templates under ${TEMPLATES}.

  An agent started this way does not fail: it runs every job it is handed,
  finds nothing, and reports a clean scan for assets that were never actually
  tested. That is worse than being down, because a down agent is visible.

  Either give the container outbound access to github.com so the corpus can be
  fetched, or mount an existing template directory at ${TEMPLATES}.
EOF
    exit 78   # EX_CONFIG
fi

echo "veyrs-agent: $(find "$TEMPLATES" -name '*.yaml' -type f | wc -l) templates under ${TEMPLATES}"
export NUCLEI_TEMPLATES="$TEMPLATES"

# Any argument means "run this instead" -- a shell, or nuclei by hand.
if [ "$#" -gt 0 ]; then
    exec "$@"
fi

# --poll/--job-timeout mirror the host unit's ExecStart.
exec python /opt/veyrs/integrations/veyrs-agent/veyrs_agent.py \
    --poll "${VEYRS_AGENT_POLL:-5}" \
    --job-timeout "${VEYRS_AGENT_JOB_TIMEOUT:-1800}"
