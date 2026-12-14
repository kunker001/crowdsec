#!/usr/bin/env bash
set -euo pipefail

UI_PORT="${UI_PORT:-18088}"
UI_BIN_SRC="${UI_BIN_SRC:-/tmp/crowdsec-ui.new}"
UI_UNIT_SRC="${UI_UNIT_SRC:-/tmp/crowdsec-ui.service}"
UI_ENV="/etc/crowdsec/crowdsec-ui.env"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Must run as root" >&2
    exit 1
fi

if [[ -f "$UI_BIN_SRC" ]]; then
    install -m 0755 -o root -g root "$UI_BIN_SRC" /usr/local/bin/crowdsec-ui
    rm -f "$UI_BIN_SRC"
fi

if [[ ! -x /usr/local/bin/crowdsec-ui ]]; then
    echo "/usr/local/bin/crowdsec-ui not found; upload binary to $UI_BIN_SRC first" >&2
    exit 1
fi

if [[ ! -s "$UI_ENV" ]]; then
    TOKEN="$(openssl rand -hex 16)"
    printf 'CROWDSEC_UI_TOKEN=%s\n' "$TOKEN" > "$UI_ENV"
    chown root:root "$UI_ENV"
    chmod 0600 "$UI_ENV"
fi

TOKEN="$(grep '^CROWDSEC_UI_TOKEN=' "$UI_ENV" | cut -d= -f2-)"

if [[ -f "$UI_UNIT_SRC" ]]; then
    install -m 0644 -o root -g root "$UI_UNIT_SRC" /etc/systemd/system/crowdsec-ui.service
    rm -f "$UI_UNIT_SRC"
fi

systemctl daemon-reload
systemctl enable --now crowdsec-ui
systemctl restart crowdsec-ui

sleep 1
systemctl is-active crowdsec-ui
echo "CROWDSEC_UI_TOKEN=${TOKEN}"
curl -fsS -H "X-Admin-Token: ${TOKEN}" "http://127.0.0.1:${UI_PORT}/api/overview" | head -c 400
echo ""
