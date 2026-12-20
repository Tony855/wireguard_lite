#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/singbox-H.sh"
VALIDATOR="${1:?usage: test-singbox-H-generated-config.sh /path/to/sing-box}"
[[ -x "$VALIDATOR" ]] || { echo "sing-box validator is not executable" >&2; exit 1; }

source "$SCRIPT"
tmp="$(mktemp -d)"
trap 'status=$?; if (( status != 0 )); then printf "Generated-config test aborted: inbound=%s outbound=%s status=%s\\n" "${INBOUND_TYPE:-unset}" "${OUTBOUND_TYPE:-unset}" "$status" >&2; fi; rm -rf "$tmp"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
  -subj '/CN=example.com' -days 1 >/dev/null 2>&1

CONFIG_FILE="$tmp/config.json"
# Preserve the failing generated document in CI logs for actionable schema diagnostics.
BIN="$tmp/validator-wrapper"
cat >"$BIN" <<'WRAPPER'
#!/usr/bin/env bash
set +e
printf 'sing-box validator wrapper invoked: %s\n' "$*" >&2
"$REAL_VALIDATOR" "$@"
status=$?
if (( status != 0 )); then
  printf 'Generated config rejected by sing-box; config follows:\n' >&2
  cat "$CONFIG_FILE" >&2
fi
exit "$status"
WRAPPER
chmod 0700 "$BIN"
export REAL_VALIDATOR="$VALIDATOR" CONFIG_FILE
CONFIG_DIR="$tmp"
LISTEN_ADDRESS=127.0.0.1
EGRESS_WANT4=false
EGRESS_WANT6=false
EGRESS_IPV4=""
EGRESS_IPV6=""
OUTBOUND_TYPE=direct
START_PORT=21080
PORT_COUNT=1

for INBOUND_TYPE in mixed socks http vmess vless shadowsocks trojan hysteria2 tuic anytls; do
  case "$INBOUND_TYPE" in
    mixed|socks|http) answers=$'n\n' ;;
    vmess) answers=$'bf000d23-0752-40b4-affe-68f7707a9661\n\n' ;;
    vless) answers=$'bf000d23-0752-40b4-affe-68f7707a9661\n\n'"$tmp/cert.pem"$'\n'"$tmp/key.pem"$'\n' ;;
    shadowsocks) answers=$'\na-schema-test-password\n' ;;
    trojan|anytls) answers=$'a-schema-test-password\n'"$tmp/cert.pem"$'\n'"$tmp/key.pem"$'\n' ;;
    hysteria2|tuic) answers=$'bf000d23-0752-40b4-affe-68f7707a9661\na-schema-test-password\n'"$tmp/cert.pem"$'\n'"$tmp/key.pem"$'\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated inbound schema passed: %s\n' "$INBOUND_TYPE"
done

# Validate the real outbound builder and the final assembled config as well.
INBOUND_TYPE=mixed
START_PORT=22080
for OUTBOUND_TYPE in socks http shadowsocks vmess vless trojan hysteria2 tuic anytls; do
  case "$OUTBOUND_TYPE" in
    socks) answers= ;;
    http) answers= ;;
    shadowsocks) answers= ;;
    vmess) answers= ;;
    vless) answers= ;;
    trojan|anytls) answers= ;;
    hysteria2) answers= ;;
    tuic) answers= ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
n\nproxy.example.com\n1080\nn\nn\n' ;;
    http) answers=$'proxy.example.com\n8080\nn\nn\nn\n' ;;
    shadowsocks) answers=$'proxy.example.com\n8388\naes-128-gcm\na-schema-test-password\nn\n' ;;
    vmess) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n' ;;
    vless) answers=$'proxy.example.com\n443\nbf000d23-0752-40b4-affe-68f7707a9661\nY\n\n\n\n' ;;
    trojan|anytls) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    hysteria2) answers=$'proxy.example.com\n443\na-schema-test-password\n\nn\n' ;;
    tuic) answers=$'proxy.example.com\n443\na-schema-test-password\nbf000d23-0752-40b4-affe-68f7707a9661\n\nn\n' ;;
  esac
  create_config <<<"$answers"
  "$BIN" check -c "$CONFIG_FILE"
  printf 'Generated outbound schema passed: %s\n' "$OUTBOUND_TYPE"
done
