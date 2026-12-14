#!/usr/bin/env bash
set -euo pipefail

CONFIG_ENV="/etc/geo-cn-only/config.env"
if [[ -f "$CONFIG_ENV" ]]; then
    # shellcheck disable=SC1090
    source "$CONFIG_ENV"
fi

WAN_IF="${WAN_IF:-$(ip -4 route show default 2>/dev/null | awk '/default/ {print $5; exit}')}"
STATE_DIR="${STATE_DIR:-/var/lib/geo-cn-only}"
CONF_DIR="${CONF_DIR:-/etc/geo-cn-only}"
ALLOWLIST_FILE="${ALLOWLIST_FILE:-${CONF_DIR}/allowlist.txt}"
CIDR_FILE="${CIDR_FILE:-${STATE_DIR}/cn_ipv4.txt}"
NFT_FILE="${NFT_FILE:-${STATE_DIR}/geo_cn_only.nft}"
MIN_CIDRS="${MIN_CIDRS:-2000}"

PRIMARY_URL="${PRIMARY_URL:-https://ispip.clang.cn/all_cn.txt}"
FALLBACK_URL="${FALLBACK_URL:-https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt}"

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "Must run as root" >&2
        exit 1
    fi
}

require_wan_if() {
    if [[ -z "${WAN_IF}" ]]; then
        echo "Cannot determine WAN_IF from default route; set WAN_IF in ${CONFIG_ENV}" >&2
        exit 1
    fi
}

download_cidrs() {
    mkdir -p "$STATE_DIR" "$CONF_DIR"
    local tmp_raw tmp_clean count
    tmp_raw="$(mktemp)"
    tmp_clean="$(mktemp)"
    trap 'rm -f "$tmp_raw" "$tmp_clean"' RETURN

    if ! curl -fsSL --connect-timeout 10 --max-time 30 "$PRIMARY_URL" -o "$tmp_raw"; then
        echo "Primary CIDR URL failed, trying fallback..." >&2
        curl -fsSL --connect-timeout 10 --max-time 45 "$FALLBACK_URL" -o "$tmp_raw"
    fi

    grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' "$tmp_raw" | sort -u > "$tmp_clean" || true
    count="$(wc -l < "$tmp_clean")"
    if [[ "$count" -lt "$MIN_CIDRS" ]]; then
        echo "Refusing CIDR update: only $count valid CIDRs (< $MIN_CIDRS)" >&2
        exit 1
    fi

    install -m 0644 "$tmp_clean" "$CIDR_FILE"
    echo "Downloaded $count CN IPv4 CIDRs -> $CIDR_FILE"
}

build_nft() {
    require_wan_if
    mkdir -p "$STATE_DIR" "$CONF_DIR"
    if [[ ! -s "$CIDR_FILE" ]]; then
        download_cidrs
    fi

    local cidr_count allow_elems cn_elems tmp_nft
    cidr_count="$(wc -l < "$CIDR_FILE")"
    if [[ "$cidr_count" -lt "$MIN_CIDRS" ]]; then
        echo "Invalid $CIDR_FILE ($cidr_count lines < $MIN_CIDRS)" >&2
        exit 1
    fi

    allow_elems=""
    if [[ -f "$ALLOWLIST_FILE" ]]; then
        allow_elems="$(grep -vE '^\s*(#|$)' "$ALLOWLIST_FILE" | sed 's/^\s*//;s/\s*$//' | awk '{
            if ($0 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print $0 "/32";
            else if ($0 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) print $0;
        }' | paste -sd ',' -)"
    fi

    cn_elems="$(paste -sd ',' "$CIDR_FILE")"

    tmp_nft="$(mktemp)"
    {
        cat <<'EOF'
table inet geo_cn_only
delete table inet geo_cn_only

table inet geo_cn_only {
    set private_v4 {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 }
    }

    set custom_allow_v4 {
        type ipv4_addr
        flags interval
        auto-merge
EOF
        if [[ -n "$allow_elems" ]]; then
            echo "        elements = { ${allow_elems} }"
        fi
        cat <<EOF
    }

    set cn_v4 {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { ${cn_elems} }
    }

    chain input {
        type filter hook input priority -20; policy accept;
        iifname != "${WAN_IF}" accept
        ct state established,related accept
        ip saddr @private_v4 accept
        ip saddr @custom_allow_v4 accept
        ip saddr @cn_v4 accept
        meta nfproto ipv4 counter drop
    }

    chain forward {
        type filter hook forward priority -20; policy accept;
        iifname != "${WAN_IF}" accept
        ct state established,related accept
        ip saddr @private_v4 accept
        ip saddr @custom_allow_v4 accept
        ip saddr @cn_v4 accept
        meta nfproto ipv4 counter drop
    }
}
EOF
    } > "$tmp_nft"

    nft -c -f "$tmp_nft"
    install -m 0644 "$tmp_nft" "$NFT_FILE"
    rm -f "$tmp_nft"
    nft -f "$NFT_FILE"
    echo "Loaded table inet geo_cn_only ($cidr_count CN CIDRs on ${WAN_IF})"
}

disable_nft() {
    if nft list table inet geo_cn_only >/dev/null 2>&1; then
        nft delete table inet geo_cn_only
        echo "Removed table inet geo_cn_only"
    else
        echo "table inet geo_cn_only not present"
    fi
}

status_nft() {
    local count="0"
    if [[ -f "$CIDR_FILE" ]]; then
        count="$(wc -l < "$CIDR_FILE")"
    fi
    echo "WAN interface: ${WAN_IF:-unknown}"
    echo "CIDR file: ${CIDR_FILE} (${count} entries)"
    if [[ -f "$ALLOWLIST_FILE" ]]; then
        echo "Custom allowlist:"
        grep -vE '^\s*(#|$)' "$ALLOWLIST_FILE" || true
    fi
    if nft list table inet geo_cn_only >/dev/null 2>&1; then
        echo "nftables table inet geo_cn_only: ACTIVE"
        nft list chain inet geo_cn_only input
        nft list chain inet geo_cn_only forward
    else
        echo "nftables table inet geo_cn_only: INACTIVE"
    fi
}

require_root
case "${1:-}" in
    enable)
        build_nft
        ;;
    update)
        download_cidrs
        build_nft
        ;;
    disable)
        disable_nft
        ;;
    status)
        status_nft
        ;;
    *)
        echo "Usage: $0 {enable|update|disable|status}" >&2
        exit 2
        ;;
esac
