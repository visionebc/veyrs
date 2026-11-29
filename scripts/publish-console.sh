#!/usr/bin/env bash
# scripts/publish-console.sh <docroot> [--owner USER:GROUP] [--dry-run]
#
# Publish the console of THIS checkout into an nginx document root and prove it
# arrived: index.html, app.js, console.css, theme-boot.js, fonts/, modules/ and i18n/.
#
#   * every file is installed with `install -o <owner> -m 644` (default owner
#     www-data:www-data), directories 755;
#   * modules/ and i18n/ are REPLACED whole: an asset or a catalog removed from
#     the release must not keep being served from the docroot;
#   * fonts/ and the top-level files are overwritten in place (nothing else in
#     the docroot is touched: /static/ belongs to the brand copy, see install.sh);
#   * afterwards every published file is compared with the checkout (cmp) and a
#     report prints one md5 per tree and the fingerprint of the whole console,
#     the same `console=<12 hex>` deploy notes already quote.
#
# Exit 0 = the docroot matches the checkout byte for byte; 1 = a mismatch
# (listed); 2 = usage error. Run it as root (it chowns), after the checkout is
# at the release; it neither reloads nginx nor restarts anything (the console
# is static and every asset URL carries a ?v= cache-buster).
set -euo pipefail

usage() { echo "usage: $0 <docroot> [--owner USER:GROUP] [--dry-run]" >&2; exit 2; }
DOCROOT="${1:-}"; [ -n "$DOCROOT" ] || usage; shift
OWNER="www-data:www-data"
DRY=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --owner) OWNER="${2:?}"; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        *) usage ;;
    esac
done
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "${HERE}/../frontend/console" && pwd)"
USER_PART="${OWNER%%:*}"; GROUP_PART="${OWNER#*:}"

run() { if [ "$DRY" = "1" ]; then echo "[dry-run] $*"; else "$@"; fi; }

[ -f "$SRC/index.html" ] || { echo "!!! no console at $SRC" >&2; exit 2; }
run install -d -o "$USER_PART" -g "$GROUP_PART" -m 755 "$DOCROOT"

TOP=(index.html app.js console.css theme-boot.js)
for f in "${TOP[@]}"; do
    run install -o "$USER_PART" -g "$GROUP_PART" -m 644 "$SRC/$f" "$DOCROOT/$f"
done

for sub in fonts modules i18n; do
    [ -d "$SRC/$sub" ] || continue
    if [ "$sub" != fonts ]; then
        run rm -rf "${DOCROOT:?}/$sub"
    fi
    while IFS= read -r d; do
        run install -d -o "$USER_PART" -g "$GROUP_PART" -m 755 "$DOCROOT/$d"
    done < <(cd "$SRC" && find "$sub" -type d | sort)
    while IFS= read -r f; do
        run install -o "$USER_PART" -g "$GROUP_PART" -m 644 "$SRC/$f" "$DOCROOT/$f"
    done < <(cd "$SRC" && find "$sub" -type f ! -name '.gitkeep' | sort)
done

[ "$DRY" = "1" ] && { echo "[dry-run] nothing written"; exit 0; }

# ---- verification -----------------------------------------------------------
bad=0
mapfile -t FILES < <(cd "$SRC" && { printf '%s\n' "${TOP[@]}"; \
    for sub in fonts modules i18n; do [ -d "$sub" ] && find "$sub" -type f ! -name '.gitkeep'; done; } | sort)
for f in "${FILES[@]}"; do
    if ! cmp -s "$SRC/$f" "$DOCROOT/$f"; then
        echo "MISMATCH $DOCROOT/$f"
        bad=1
    fi
done
for sub in modules i18n; do
    [ -d "$DOCROOT/$sub" ] || continue
    while IFS= read -r f; do
        [ -f "$SRC/$f" ] || { echo "STALE $DOCROOT/$f (not in the checkout)"; bad=1; }
    done < <(cd "$DOCROOT" && find "$sub" -type f | sort)
done

digest() { (cd "$1" && printf '%s\n' "${@:2}" | xargs -r md5sum | md5sum | cut -c1-12); }
tree() { (cd "$SRC" && [ -d "$1" ] && find "$1" -type f ! -name '.gitkeep' | sort) || true; }
echo "published to $DOCROOT (${#FILES[@]} files):"
for f in "${TOP[@]}"; do
    printf '  %-12s %s\n' "$f" "$(md5sum < "$DOCROOT/$f" | cut -c1-32)"
done
for sub in fonts modules i18n; do
    mapfile -t T < <(tree "$sub")
    [ "${#T[@]}" -gt 0 ] && printf '  %-12s %s (%d files)\n' "$sub/" "$(digest "$DOCROOT" "${T[@]}")" "${#T[@]}"
done
echo "$(hostname): console=$(cat "$DOCROOT"/{index.html,console.css,app.js} | md5sum | cut -c1-12) all=$(digest "$DOCROOT" "${FILES[@]}") $( [ "$bad" = 0 ] && echo verified || echo MISMATCH)"
exit "$bad"
