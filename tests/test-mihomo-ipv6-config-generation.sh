#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${MIHOMO_TEST_BIN:?MIHOMO_TEST_BIN must point to a validated Mihomo binary}"
[[ -x "$MIHOMO_TEST_BIN" ]] || { echo "Mihomo test binary is not executable" >&2; exit 1; }

source "$ROOT_DIR/mihomoH-ipv6.sh"

TEST_ROOT=$(mktemp -d)
trap 'rm -rf -- "$TEST_ROOT"' EXIT
CONFIG_DIR="$TEST_ROOT/live-config"
CONFIG_FILE="$CONFIG_DIR/config.yaml"
LOG_DIR="$TEST_ROOT/log"
LOG_FILE="$LOG_DIR/mihomo.log"
LOG_LEVEL="info"
OUTBOUND_IP_VERSION="ipv6"
OUTBOUND_DESC="IPv6-only"
OUTBOUND_IPV4_DISABLED="true"
EGRESS_MARK_BASE=4096
EGRESS_WANT4=false
EGRESS_WANT6=false
PUBLIC_IPV4="198.51.100.10"
DNS_SERVERS=("1.1.1.1" "2606:4700:4700::1111")
install -d -m 0750 "$CONFIG_DIR" "$LOG_DIR"

TLS_CERT="$TEST_ROOT/test-cert.pem"
TLS_KEY="$TEST_ROOT/test-key.pem"
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TLS_KEY" -out "$TLS_CERT" \
    -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com" -days 30 >/dev/null 2>&1

UUID="123e4567-e89b-12d3-a456-426614174000"
PORT=21080
for protocol in vmess socks http shadowsocks vless trojan anytls hysteria2 tuic; do
    protocol_dir="$TEST_ROOT/$protocol"
    install -d -m 0755 "$protocol_dir"
    cert_arg=""
    key_arg=""
    domain_arg=""
    case "$protocol" in
        vless|trojan|anytls|hysteria2|tuic)
            cert_arg="$TLS_CERT"
            key_arg="$TLS_KEY"
            domain_arg="example.com"
            ;;
    esac

    before_live_cert=""
    before_live_key=""
    if [[ -e "$CONFIG_DIR/server.crt" ]]; then
        before_live_cert=$(sha256sum "$CONFIG_DIR/server.crt" | awk '{print $1}')
        before_live_key=$(sha256sum "$CONFIG_DIR/server.key" | awk '{print $1}')
    fi

    generate_mihomo_config "$protocol" "$PORT" 1 "$UUID" "/ws" "testuser" "test-password-123" \
        "$cert_arg" "$key_arg" "$domain_arg" "$protocol_dir/config.yaml"

    staged_cert="$protocol_dir/tls/server.crt"
    staged_key="$protocol_dir/tls/server.key"
    if [[ -n "$cert_arg" && -f "$staged_cert" ]]; then
        after_live_cert=""
        after_live_key=""
        if [[ -e "$CONFIG_DIR/server.crt" ]]; then
            after_live_cert=$(sha256sum "$CONFIG_DIR/server.crt" | awk '{print $1}')
            after_live_key=$(sha256sum "$CONFIG_DIR/server.key" | awk '{print $1}')
        fi
        [[ "$after_live_cert" == "$before_live_cert" && "$after_live_key" == "$before_live_key" ]] || {
            echo "Staged TLS generation modified live certificate files before validation ($protocol)" >&2
            exit 1
        }
        "$MIHOMO_TEST_BIN" -t -d "$protocol_dir"
        sed -i "s|$staged_cert|$CONFIG_DIR/server.crt|g" "$protocol_dir/config.yaml"
        sed -i "s|$staged_key|$CONFIG_DIR/server.key|g" "$protocol_dir/config.yaml"
        install -o nobody -g "$(detect_group)" -m 0640 "$staged_cert" "$CONFIG_DIR/server.crt"
        install -o nobody -g "$(detect_group)" -m 0640 "$staged_key" "$CONFIG_DIR/server.key"
        "$MIHOMO_TEST_BIN" -t -d "$protocol_dir"
    else
        # Legacy baseline copies TLS files to the live directory during generation.
        "$MIHOMO_TEST_BIN" -t -d "$protocol_dir"
    fi

    PORT=$((PORT + 1))
done

echo "Mihomo protocol config generation and parser validation passed."
