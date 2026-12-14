#!/usr/bin/env bash
set -euo pipefail

BOUNCER_CFG="/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
BOUNCER_NAME="cs-firewall-bouncer"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Must run as root" >&2
    exit 1
fi

if ! cscli bouncers list -o json | grep -q '"name"'; then
    KEY="$(cscli bouncers add "${BOUNCER_NAME}" -o raw)"
    if [[ -f "$BOUNCER_CFG" ]] && grep -q '<API_KEY>' "$BOUNCER_CFG"; then
        sed -i "s|<API_KEY>|${KEY}|g" "$BOUNCER_CFG"
    else
        cat > /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local <<EOF
api_key: "${KEY}"
EOF
        chmod 0600 /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local
    fi
    echo "Registered ${BOUNCER_NAME} and updated config"
elif [[ -f "$BOUNCER_CFG" ]] && grep -q '<API_KEY>' "$BOUNCER_CFG"; then
    cscli bouncers delete "${BOUNCER_NAME}" >/dev/null 2>&1 || true
    KEY="$(cscli bouncers add "${BOUNCER_NAME}" -o raw)"
    sed -i "s|<API_KEY>|${KEY}|g" "$BOUNCER_CFG"
    echo "Replaced placeholder API_KEY for ${BOUNCER_NAME}"
else
    echo "Bouncer already registered with API key"
fi

systemctl restart crowdsec-firewall-bouncer
systemctl is-active crowdsec-firewall-bouncer
cscli bouncers list
