#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/lib/public-ip-pool.sh"
source "$ROOT/lib/client-snat.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
CONFIG_DIR="$TMP/etc/wireguard"
WG_IP_POOL_DIR="$CONFIG_DIR/ip-pools"
mkdir -p "$CONFIG_DIR"
CONF="$CONFIG_DIR/wg0.conf"

cat > "$CONF" <<'CONF_EOF'
[Interface]
Address = 10.20.0.1/24
PrivateKey = test
ListenPort = 51820
# WG_CLIENT_SNAT client=10.20.0.2 nat=203.0.113.10 iface=eth0
PostUp = legacy hook one
PostDown = legacy hook two
[Peer]
PublicKey = peer
AllowedIPs = 10.20.0.2/32
CONF_EOF
wg_client_snat_remove_config "$CONF" 10.20.0.2
! grep -q 'WG_CLIENT_SNAT client=10.20.0.2' "$CONF"
! grep -q 'legacy hook' "$CONF"
grep -q 'PublicKey = peer' "$CONF"

cat > "$CONF" <<'CONF_EOF'
[Interface]
Address = 10.20.0.1/24
PostDown = legacy command -s 10.20.0.4/32 -o ens3 -j SNAT --to-source 203.0.113.14
CONF_EOF
[[ "$(wg_client_snat_find_iface "$CONF" 10.20.0.4 203.0.113.14)" == "ens3" ]]
cat >> "$CONF" <<'CONF_EOF'
# WG_CLIENT_SNAT client=10.20.0.4 nat=203.0.113.14 iface=eth0
PostDown = legacy command -s 10.20.0.4/32 -o eth0 -j SNAT --to-source 203.0.113.14
CONF_EOF
[[ "$(wg_client_snat_find_iface "$CONF" 10.20.0.4 203.0.113.14)" == "eth0" ]]

CLIENT_ARTIFACT="$TMP/client-cleanup/client.conf"
mkdir -p "$(dirname "$CLIENT_ARTIFACT")"
printf 'client config\n' > "$CLIENT_ARTIFACT"
printf 'png\n' > "\${CLIENT_ARTIFACT}.png"
STAGED_DIR="$(wg_client_snat_stage_client_files "$CLIENT_ARTIFACT")"
[[ -f "$STAGED_DIR/client.conf" && -f "$STAGED_DIR/client.png" ]]
[[ ! -e "$CLIENT_ARTIFACT" && ! -e "\${CLIENT_ARTIFACT}.png" ]]
wg_client_snat_purge_staged_client_files "$STAGED_DIR"
[[ ! -e "$STAGED_DIR" ]]

CLIENT_ARTIFACT="$TMP/client-cleanup-fail/client.conf"
mkdir -p "$(dirname "$CLIENT_ARTIFACT")"
printf 'client config\n' > "$CLIENT_ARTIFACT"
printf 'png\n' > "\${CLIENT_ARTIFACT}.png"
cat > "$TMP/mv" <<'MOCK_MV'
#!/usr/bin/env bash
case "$*" in *client.png) exit 1 ;; esac
exec /bin/mv "$@"
MOCK_MV
chmod +x "$TMP/mv"
if PATH="$TMP:$PATH" wg_client_snat_stage_client_files "$CLIENT_ARTIFACT"; then
  echo "staging unexpectedly succeeded after QR move failure" >&2
  exit 1
fi
[[ -f "$CLIENT_ARTIFACT" && -f "\${CLIENT_ARTIFACT}.png" ]]

for invalid_name in '' '.' '..' '../wg1/client' 'client\other' $'client\nname' $'client\rname'; do
  if wg_client_snat_validate_client_name "$invalid_name"; then
    echo "unsafe client name accepted: $invalid_name" >&2
    exit 1
  fi
done
for valid_name in client1 client-1 client_1 'client name' '客户端1'; do
  wg_client_snat_validate_client_name "$valid_name"
done

! grep -Eq '(^|[[:space:]])iptables[[:space:]]' "$ROOT/lib/client-snat.sh"
echo "legacy client metadata and lifecycle tests passed"
