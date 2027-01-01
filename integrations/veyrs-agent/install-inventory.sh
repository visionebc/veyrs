#!/bin/sh
# Reports the installed packages of this Linux server to VEYRS, every 6 hours.
#
#   curl -fsSL -H "X-Agent-Token: ..." https://VEYRS/api/v1/agents/self/installer | sudo sh -s -- https://VEYRS
#
# VEYRS fills in the token, the server name and the program. Running it again
# updates the program. It opens no port, scans nothing and has its own account.
# To remove it:
#   systemctl disable --now veyrs-inventory
#   rm -r /opt/veyrs-inventory /etc/veyrs-inventory.env /etc/systemd/system/veyrs-inventory.service
#   userdel veyrs-inventory
set -eu

NAME=veyrs-inventory
DIR=/opt/$NAME
ENV_FILE=/etc/$NAME.env
UNIT=/etc/systemd/system/$NAME.service

die() { echo "VEYRS: $*" >&2; exit 1; }

# Everything is inside main(), so a download cut halfway runs nothing.
main() {
    url=${1:-}
    [ "$(id -u)" = 0 ] || die "run it as root (sudo)"
    case "$url" in
        *[!A-Za-z0-9.:/_\[\]-]*) die "that address of VEYRS is not valid" ;;
        https://?*|http://?*) ;;
        *) die "give the address of VEYRS: ... | sudo sh -s -- https://VEYRS" ;;
    esac
    command -v systemctl >/dev/null || die "this server does not use systemd"
    command -v dpkg-query >/dev/null || command -v rpm >/dev/null || die "no dpkg or rpm on this server"

    python=
    for p in python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7; do
        if command -v "$p" >/dev/null && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 7))'; then
            python=$(command -v "$p"); break
        fi
    done
    [ -n "$python" ] || die "Python 3.7 or later is needed. Install it next to the system one, for example: dnf install python39, or zypper install python311"

    id "$NAME" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir / --shell /usr/sbin/nologin "$NAME"
    mkdir -p "$DIR"
    chmod 755 "$DIR"
    program > "$DIR/veyrs_agent.py"
    chmod 644 "$DIR/veyrs_agent.py"

    (umask 077; rm -f "$ENV_FILE"; cat > "$ENV_FILE" <<END
VEYRS_URL=$url
VEYRS_AGENT_TOKEN=$TOKEN
VEYRS_AGENT_ALLOW=$TARGET
VEYRS_AGENT_INVENTORY_TARGET=$TARGET
END
    )

    cat > "$UNIT" <<END
[Unit]
Description=VEYRS package inventory
After=network-online.target
Wants=network-online.target

[Service]
User=$NAME
EnvironmentFile=$ENV_FILE
Environment=PYTHONUNBUFFERED=1
ExecStart=$python $DIR/veyrs_agent.py --poll 60
KillSignal=SIGINT
Restart=always
RestartSec=30
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=full
ProtectHome=yes

[Install]
WantedBy=multi-user.target
END

    echo "VEYRS: sending the packages of $TARGET ..."
    set -a; . "$ENV_FILE"; set +a
    if ! out=$(runuser -u "$NAME" -- "$python" "$DIR/veyrs_agent.py" --inventory-now 2>&1); then
        echo "$out" >&2
        die "the first report failed (see above). Nothing was started: fix it and run this again"
    fi
    echo "$out" | grep ' veyrs-agent inventory: ' || true
    systemctl daemon-reload
    systemctl enable "$NAME" >/dev/null 2>&1
    systemctl restart "$NAME"
    echo "VEYRS: done. The packages of $TARGET are sent every 6 hours (service $NAME)."
}

TOKEN=@TOKEN@
TARGET=@TARGET@

program() {
cat <<'VEYRS_PROGRAM_END'
@PROGRAM@
VEYRS_PROGRAM_END
}

main "$@"
