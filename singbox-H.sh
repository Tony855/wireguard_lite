#!/usr/bin/env bash
# sing-box dual-stack multi-protocol server manager
# New standalone implementation. Does not modify or manage Mihomo files/services.
set -Eeuo pipefail
IFS=$'\n\t'

VERSION="1.0.0"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN="${SINGBOX_H_BIN:-/usr/local/bin/singbox-H}"
CONFIG_DIR="${SINGBOX_H_CONFIG_DIR:-/etc/singbox-H}"
CONFIG_FILE="${SINGBOX_H_CONFIG_FILE:-${CONFIG_DIR}/config.json}"
SERVICE="${SINGBOX_H_SERVICE_FILE:-/etc/systemd/system/singbox-H.service}"
EGRESS_SCRIPT="${SINGBOX_H_EGRESS_SCRIPT:-/usr/local/libexec/singbox-H-egress}"
EGRESS_SERVICE="${SINGBOX_H_EGRESS_SERVICE_FILE:-/etc/systemd/system/singbox-H-egress.service}"
EGRESS_TIMER="${SINGBOX_H_EGRESS_TIMER_FILE:-/etc/systemd/system/singbox-H-egress.timer}"
STATE_DIR="${SINGBOX_H_STATE_DIR:-/var/lib/singbox-H}"
PROBE_STATE_FILE="${SINGBOX_H_PROBE_STATE_FILE:-${STATE_DIR}/egress-probe-state.tsv}"
APPLY_LOCK_FD=""
LOG_DIR="${SINGBOX_H_LOG_DIR:-/var/log/singbox-H}"
PREVIEW_DIR=""
MARK_BASE=5898240
TABLE_BASE=59000
PRIORITY_BASE=19000
RESOURCE_MARKS=()
RESOURCE_TABLES=()
RESOURCE_PRIORITIES=()
WIREGUARD_ROUTING_MARK=""
SINGBOX_REPO="SagerNet/sing-box"
SINGBOX_DEFAULT_VERSION="v1.14.10"
SINGBOX_VERSION="${SINGBOX_VERSION:-$SINGBOX_DEFAULT_VERSION}"
EGRESS_MODE="${EGRESS_MODE:-auto}" # auto|ipv4|ipv6|dual
EGRESS_IPV4="${EGRESS_IPV4:-}"
EGRESS_IPV6="${EGRESS_IPV6:-}"
PUBLIC_IPV4="${PUBLIC_IPV4:-}"
EGRESS_PROBE_TARGETS4="${EGRESS_PROBE_TARGETS4:-1.1.1.1:443,8.8.8.8:443,9.9.9.9:443}"
EGRESS_PROBE_TARGETS6="${EGRESS_PROBE_TARGETS6:-[2606:4700:4700::1111]:443,[2001:4860:4860::8888]:443,[2620:fe::fe]:443}"
EGRESS_PROBE_FAILURE_THRESHOLD="${EGRESS_PROBE_FAILURE_THRESHOLD:-2}"
EGRESS_PROBE_RECOVERY_THRESHOLD="${EGRESS_PROBE_RECOVERY_THRESHOLD:-2}"

log(){ printf '[%s] %s\n' "$1" "$2"; }
usage(){
 cat <<'USAGE'
singbox-H — sing-box multi-protocol proxy server manager
Usage:
  sudo bash singbox-H.sh                 Interactive setup/configuration
  sudo bash singbox-H.sh install         Install dependencies and sing-box binary
  sudo bash singbox-H.sh status          Show service and egress status
  sudo bash singbox-H.sh upgrade [VERSION]  Upgrade to a selected version (default: v1.14.10)
  sudo bash singbox-H.sh uninstall       Remove singbox-H-managed files/services
  sudo bash singbox-H.sh --version       Print manager version
  sudo bash singbox-H.sh --help          Show this help
  sudo bash singbox-H.sh --validate-json FILE
  bash singbox-H.sh --migrate-v1-json V1_FILE OUTPUT_V2_FILE SERVICE_ID
  sudo bash singbox-H.sh --preview-json FILE [SING_BOX_BINARY]
  sudo bash singbox-H.sh --config-json FILE
  sudo bash singbox-H.sh --socks-provision-v2 ID SERVER [DEFAULTS_FILE] [EXPORT_DIR]
  sudo bash singbox-H.sh --socks-release-v2 ID [DEFAULTS_FILE] [EXPORT_DIR]
  sudo bash singbox-H.sh --socks-export-v2 ID SERVER [DEFAULTS_FILE] [EXPORT_DIR]
  bash singbox-H.sh --socks-inventory-v2 [DEFAULTS_FILE]

Environment: SINGBOX_H_BIN, SINGBOX_H_CONFIG_DIR, SINGBOX_H_CONFIG_FILE,
SINGBOX_H_SERVICE_FILE, SINGBOX_H_STATE_DIR, SINGBOX_H_LOG_DIR,
SINGBOX_VERSION, EGRESS_MODE, EGRESS_IPV4, EGRESS_IPV6.

Proxy inbound protocols: SOCKS5, HTTP, VMess, Shadowsocks, VLESS,
Trojan, AnyTLS, Hysteria2, TUIC. WireGuard is optional compatibility.

Legacy v1 model: one inbound protocol with a port range.
Services v2 supports multi-service validation, read-only preview and transactional apply.
Formal apply allocates owned routing resources and rolls back config/network/systemd state on failure.
USAGE
}
die(){ log ERROR "$*"; exit 1; }
need(){ command -v "$1" >/dev/null 2>&1 || die "Missing dependency: $1"; }
root(){
 if [[ "${SINGBOX_H_TEST_MODE:-0}" == 1 ]]; then
   [[ -n "${SINGBOX_H_TEST_ROOT:-}" ]] || die "Test mode requires SINGBOX_H_TEST_ROOT."
   local path
   for path in "$BIN" "$CONFIG_DIR" "$CONFIG_FILE" "$SERVICE" "$EGRESS_SCRIPT" "$EGRESS_SERVICE" "$EGRESS_TIMER" "$STATE_DIR" "$LOG_DIR"; do
     case "$path" in "${SINGBOX_H_TEST_ROOT}"/*) ;; *) die "Test mode path escapes SINGBOX_H_TEST_ROOT: $path";; esac
   done
   return 0
 fi
 (( EUID == 0 )) || die "Run as root."
}
valid_port(){ [[ "$1" =~ ^[0-9]{1,5}$ ]] && ((10#$1>=1 && 10#$1<=65535)); }
valid_ipv4(){ python3 - "$1" <<'PY'
import ipaddress,sys
try:
 a=ipaddress.ip_address(sys.argv[1]); raise SystemExit(0 if a.version==4 and a.is_global else 1)
except ValueError: raise SystemExit(1)
PY
}
valid_ipv6(){ python3 - "$1" <<'PY'
import ipaddress,sys
try:
 a=ipaddress.ip_address(sys.argv[1]); raise SystemExit(0 if a.version==6 and a.is_global else 1)
except ValueError: raise SystemExit(1)
PY
}
json_escape(){ jq -Rn --arg v "$1" '$v'; }
proxy_resource_mark(){
 local index="$1"
 if (( ${#RESOURCE_MARKS[@]} > index )); then
   printf '%s' "${RESOURCE_MARKS[$index]}"
 else
   printf '%s' "$((MARK_BASE+index))"
 fi
}

detect_default(){
 local family="$1" line
 if [[ "$family" == 4 ]]; then line=$(ip -4 route show default | head -n1)
 else line=$(ip -6 route show default | head -n1); fi
 [[ -n "$line" ]] || return 1
 DEFAULT_DEV=$(awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}' <<<"$line")
 DEFAULT_GW=$(awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1);exit}}' <<<"$line")
 [[ "$DEFAULT_DEV" =~ ^[a-zA-Z0-9_.:-]+$ ]] || return 1
}
collect_addresses(){
 local family="$1" manual="$2" dev="$3" addr
 local -n output="$4"
 output=()
 if [[ "${PREVIEW_MODE:-false}" == true ]]; then
   [[ -n "$manual" ]] || return 1
   IFS=',' read -r -a raw <<<"$manual"
   for addr in "${raw[@]}"; do
     addr="${addr//[[:space:]]/}"
     if [[ "$family" == 4 ]] && valid_ipv4 "$addr"; then output+=("$addr")
     elif [[ "$family" == 6 ]] && valid_ipv6 "$addr"; then output+=("$addr")
     else die "Invalid preview IPv$family egress address: $addr"; fi
   done
   (("${#output[@]}" > 0))
   return
 fi
 if [[ -n "$manual" ]]; then
   IFS=',' read -r -a raw <<<"$manual"
   for addr in "${raw[@]}"; do
     addr="${addr//[[:space:]]/}"
     if [[ "$family" == 4 ]] && valid_ipv4 "$addr"; then
       ip -o -4 addr show dev "$dev" | awk -v a="$addr" '{split($4,x,"/"); if(x[1]==a) found=1} END{exit !found}' || die "IPv4 address $addr is not assigned to $dev."
       output+=("$addr")
     elif [[ "$family" == 6 ]] && valid_ipv6 "$addr"; then
       ip -o -6 addr show dev "$dev" | awk -v a="$addr" '{split($4,x,"/"); if(x[1]==a) found=1} END{exit !found}' || die "IPv6 address $addr is not assigned to $dev."
       output+=("$addr")
     else die "Invalid/non-global IPv$family egress address: $addr"; fi
   done
 else
   if [[ "$family" == 4 ]]; then
     while read -r addr; do addr="${addr%%/*}"; valid_ipv4 "$addr" && output+=("$addr"); done < <(ip -o -4 addr show dev "$dev" scope global | awk '{print $4}')
   else
     while read -r addr; do addr="${addr%%/*}"; [[ "$addr" == *:* ]] && valid_ipv6 "$addr" && output+=("$addr"); done < <(ip -o -6 addr show dev "$dev" scope global | awk '!/temporary|deprecated|tentative/{print $4}')
   fi
 fi
 (("${#output[@]}" > 0))
}
detect_public(){
 local v
 for v in https://api.ipify.org https://ipv4.icanhazip.com; do
   if v=$(curl -4fsS --connect-timeout 3 --max-time 6 "$v" 2>/dev/null) && valid_ipv4 "$v"; then printf '%s' "$v"; return; fi
 done
 return 1
}
validate_supported_os(){
 local os_release_file="${1:-/etc/os-release}" os_id="" os_version="" major minor
 [[ -r "$os_release_file" ]] || { printf 'Cannot read operating-system release metadata: %s\n' "$os_release_file" >&2; return 1; }
 # shellcheck disable=SC1090
 . "$os_release_file"
 os_id="${ID:-}"
 os_version="${VERSION_ID:-}"
 [[ "$os_version" =~ ^[0-9]+([.][0-9]+)?$ ]] || {
   printf 'Unsupported or unrecognized operating-system version: ID=%s VERSION_ID=%s\n' "$os_id" "$os_version" >&2
   return 1
 }
 major="${os_version%%.*}"
 minor="${os_version#*.}"
 [[ "$minor" != "$os_version" ]] || minor=0
 case "$os_id" in
   ubuntu)
     if (( 10#$major < 22 || (10#$major == 22 && 10#$minor < 4) )); then
       printf 'Ubuntu 22.04 or newer is required; detected Ubuntu %s.\n' "$os_version" >&2
       return 1
     fi
     ;;
   debian)
     if (( 10#$major < 12 )); then
       printf 'Debian 12 or newer is required; detected Debian %s.\n' "$os_version" >&2
       return 1
     fi
     ;;
   *)
     printf 'APT-based installation supports Ubuntu 22.04+ and Debian 12+; detected ID=%s.\n' "${os_id:-unknown}" >&2
     return 1
     ;;
 esac
 return 0
}
install_dependencies(){
 if command -v apt-get >/dev/null 2>&1; then
   validate_supported_os || die "Unsupported operating system for APT installation."
   apt-get update
   DEBIAN_FRONTEND=noninteractive apt-get install -y curl jq iproute2 ca-certificates python3 util-linux
 elif command -v dnf >/dev/null 2>&1; then
   dnf install -y curl jq iproute ca-certificates python3 util-linux
 elif command -v yum >/dev/null 2>&1; then
   yum install -y curl jq iproute ca-certificates python3 util-linux
 else die "Unsupported package manager; install curl jq iproute2 python3 manually."; fi
}
install_singbox(){
 (
   set -Eeuo pipefail
   local arch asset url tmp version release_json expected_sha extracted target
   target="${1:-$BIN}"
   case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) die "Unsupported CPU architecture: $(uname -m)";; esac
   version="$SINGBOX_VERSION"
   [[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Invalid sing-box release version: $version"
   version="${version#v}"
   asset="sing-box-${version}-linux-${arch}.tar.gz"
   release_json=$(curl -fsSL --connect-timeout 10 --max-time 60 --retry 2 "https://api.github.com/repos/$SINGBOX_REPO/releases/tags/v$version") || die "Unable to read release metadata."
   expected_sha=$(jq -r --arg asset "$asset" '.assets[] | select(.name==$asset) | .digest' <<<"$release_json")
   [[ "$expected_sha" =~ ^sha256:[a-f0-9]{64}$ ]] || die "Release SHA-256 metadata is missing for $asset."
   url="https://github.com/$SINGBOX_REPO/releases/download/v$version/$asset"
   tmp=$(mktemp -d)
   trap 'rm -rf -- "$tmp"' EXIT
   curl -fL --connect-timeout 10 --max-time 300 --retry 3 "$url" -o "$tmp/sing-box.tar.gz"
   printf "%s  %s\n" "${expected_sha#sha256:}" "$tmp/sing-box.tar.gz" | sha256sum -c - >/dev/null || die "sing-box archive checksum mismatch."
   tar -xzf "$tmp/sing-box.tar.gz" -C "$tmp"
   extracted=$(find "$tmp" -type f -name sing-box -perm -u+x -print -quit)
   [[ -n "$extracted" ]] || die "sing-box executable not found in release archive."
   install -m 0755 "$extracted" "$target"
   "$target" version
 )
}

upgrade_singbox(){
 local requested_version="${1:-$SINGBOX_DEFAULT_VERSION}"
 [[ "$requested_version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Invalid sing-box release version: $requested_version (expected vX.Y.Z)."
 SINGBOX_VERSION="v${requested_version#v}"
 (
   set -Eeuo pipefail
   root
   need curl; need jq; need sha256sum; need tar; need flock; need systemctl
   [[ -x "$BIN" ]] || die "Current sing-box binary is missing; run install first."
   [[ -s "$CONFIG_FILE" ]] || die "No active config found; refusing an unvalidated binary upgrade."
   acquire_apply_lock || die "Another singbox-H operation is active; upgrade was not started."
   local tmp_dir candidate backup was_active=false old_version new_version
   tmp_dir=$(mktemp -d "$(dirname "$BIN")/.singbox-H-upgrade.XXXXXX")
   trap 'release_apply_lock; rm -rf -- "$tmp_dir"' EXIT
   candidate="$tmp_dir/sing-box.new"
   backup="$tmp_dir/sing-box.previous"
   old_version=$("$BIN" version 2>&1 | head -n 1)
   install_singbox "$candidate"
   "$candidate" check -c "$CONFIG_FILE" || die "Downloaded sing-box binary rejected the current config; active binary was not changed."
   new_version=$("$candidate" version 2>&1 | head -n 1)
   if [[ "$old_version" == "$new_version" ]]; then
     log INFO "sing-box is already at $new_version; no replacement needed."
     return 0
   fi
   cp -a -- "$BIN" "$backup"
   systemctl is-active --quiet singbox-H.service && was_active=true || :
   # Replace atomically on the same filesystem; the old executable remains available for rollback.
   mv -f -- "$candidate" "$BIN"
   if [[ "$was_active" == true ]]; then
     if ! systemctl restart singbox-H.service || ! systemctl is-active --quiet singbox-H.service; then
       log ERROR "New sing-box failed to restart; restoring the previous executable."
       install -m 0755 "$backup" "$tmp_dir/sing-box.restore"
       mv -f -- "$tmp_dir/sing-box.restore" "$BIN"
       if systemctl restart singbox-H.service && systemctl is-active --quiet singbox-H.service; then
         log WARN "Previous sing-box binary restored and service is active."
       else
         log ERROR "Previous binary was restored, but service recovery failed; inspect journalctl -u singbox-H."
       fi
       return 1
     fi
   fi
   log INFO "sing-box upgraded: $old_version -> $new_version."
 )
}

validate_mode(){
 case "$EGRESS_MODE" in auto|ipv4|ipv6|dual) ;; *) die "EGRESS_MODE must be auto, ipv4, ipv6, or dual.";; esac
}
allocate_proxy_resources(){
 local count="$1" families="$2" payload i
 payload=$(python3 "$SCRIPT_DIR/scripts/singbox-H-resource-allocator.py" \
   --count "$count" --families "$families" \
   --owned-file "${SINGBOX_H_RESOURCE_OWNED_FILE:-$STATE_DIR/egress-owned.tsv}" \
   --rt-tables-file "${RT_TABLES_FILE:-/etc/iproute2/rt_tables}") || die "Unable to allocate collision-free proxy routing resources; no live configuration was changed."
 RESOURCE_MARKS=()
 RESOURCE_TABLES=()
 RESOURCE_PRIORITIES=()
 for ((i=0;i<count;i++)); do
   RESOURCE_MARKS[i]=$(jq -er ".resources[$i].mark" <<<"$payload") || die "Resource allocator omitted mark $i."
   RESOURCE_TABLES[i]=$(jq -er ".resources[$i].table" <<<"$payload") || die "Resource allocator omitted routing table $i."
   RESOURCE_PRIORITIES[i]=$(jq -er ".resources[$i].priority" <<<"$payload") || die "Resource allocator omitted rule priority $i."
 done
}
write_egress_units(){
 cat >"$EGRESS_SERVICE" <<EOF
[Unit]
Description=sing-box-H dual-stack per-port policy routing
After=network-online.target
Wants=network-online.target
Before=singbox-H.service

[Service]
Type=oneshot
User=root
ExecStart=$EGRESS_SCRIPT
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
ReadWritePaths=$CONFIG_DIR $STATE_DIR

[Install]
WantedBy=multi-user.target
EOF
 cat >"$EGRESS_TIMER" <<EOF
[Unit]
Description=Retry singbox-H IPv4/IPv6 egress recovery

[Timer]
OnBootSec=15s
OnUnitActiveSec=30s
Persistent=true
Unit=singbox-H-egress.service

[Install]
WantedBy=timers.target
EOF
 systemctl daemon-reload
}
prepare_egress(){
 local want4=false want6=false i mark table prio addr4 addr6 dev4="" gw4="" dev6="" gw6="" resource_count families
 local prebuilt="${EGRESS_PREBUILT_OWNED:-false}"
 local -a a4=() a6=()
 if [[ "$prebuilt" == true ]]; then
   want4=true; want6=true
 else
   case "$EGRESS_MODE" in ipv4) want4=true;; ipv6) want6=true;; dual) want4=true; want6=true;; auto) want4=true; want6=true;; esac
   if detect_default 4; then dev4="$DEFAULT_DEV"; gw4="$DEFAULT_GW"; else want4=false; fi
   if detect_default 6; then dev6="$DEFAULT_DEV"; gw6="$DEFAULT_GW"; else want6=false; fi
   [[ "$EGRESS_MODE" != ipv4 && "$EGRESS_MODE" != ipv6 && "$EGRESS_MODE" != dual ]] || {
     [[ "$EGRESS_MODE" != ipv4 || -n "$dev4" ]] || die "IPv4 default route is unavailable."
     [[ "$EGRESS_MODE" != ipv6 || -n "$dev6" ]] || die "IPv6 default route is unavailable."
     [[ "$EGRESS_MODE" != dual || ( -n "$dev4" && -n "$dev6" ) ]] || die "Dual-stack mode requires both default routes."
   }
   if [[ "$want4" == true ]]; then collect_addresses 4 "$EGRESS_IPV4" "$dev4" a4 || { if [[ "$EGRESS_MODE" == auto ]]; then want4=false; else die "No usable IPv4 egress addresses."; fi; }; fi
   if [[ "$want6" == true ]]; then collect_addresses 6 "$EGRESS_IPV6" "$dev6" a6 || { if [[ "$EGRESS_MODE" == auto ]]; then want6=false; else die "No usable IPv6 egress addresses."; fi; }; fi
   [[ "$want4" == true || "$want6" == true ]] || die "Auto mode found no usable egress address."
   families=""
   [[ "$want4" != true ]] || families=4
   if [[ "$want6" == true ]]; then families="${families:+$families,}6"; fi
   resource_count="$PORT_COUNT"
   if [[ "$INBOUND_TYPE" == wireguard || "$OUTBOUND_TYPE" == wireguard ]]; then resource_count=$((PORT_COUNT+1)); fi
   allocate_proxy_resources "$resource_count" "$families"
   if [[ "$INBOUND_TYPE" == wireguard || "$OUTBOUND_TYPE" == wireguard ]]; then WIREGUARD_ROUTING_MARK="${RESOURCE_MARKS[$PORT_COUNT]}"; fi
 fi
 mkdir -p "$(dirname "$EGRESS_SCRIPT")" "$STATE_DIR"
 chmod 0755 "$(dirname "$EGRESS_SCRIPT")"
 {
   printf '#!/usr/bin/env bash\nset -Eeuo pipefail\n'
   printf 'OWNED_FILE=%q\n' "$STATE_DIR/egress-owned.tsv"
   printf 'OWNED=()\n'
   if [[ "$prebuilt" == true ]]; then
     for entry in "${EGRESS_OWNED_ENTRIES[@]}"; do printf 'OWNED+=(%q)\n' "$entry"; done
   else
   for ((i=0;i<PORT_COUNT;i++)); do
     mark="${RESOURCE_MARKS[$i]}"; table="${RESOURCE_TABLES[$i]}"; prio="${RESOURCE_PRIORITIES[$i]}"
     if [[ "$want4" == true ]]; then
       addr4="${a4[$((i % ${#a4[@]}))]}"
       printf 'OWNED+=(%q)\n' "4|$mark|$table|$prio|$gw4|$dev4|$addr4"
     fi
     if [[ "$want6" == true ]]; then
       addr6="${a6[$((i % ${#a6[@]}))]}"
       printf 'OWNED+=(%q)\n' "6|$mark|$table|$prio|$gw6|$dev6|$addr6"
     fi
   done
   if [[ "$INBOUND_TYPE" == wireguard || "$OUTBOUND_TYPE" == wireguard ]]; then
     # Keep WireGuard peer UDP sockets outside the tunnel and separate from client marks.
     mark="${RESOURCE_MARKS[$PORT_COUNT]}"; table="${RESOURCE_TABLES[$PORT_COUNT]}"; prio="${RESOURCE_PRIORITIES[$PORT_COUNT]}"
     if [[ "$want4" == true ]]; then
       printf 'OWNED+=(%q)\n' "4|$mark|$table|$prio|$gw4|$dev4|${a4[0]}|dynamic"
     else
       # Keep the endpoint mark fail-closed for IPv4 even when no IPv4 source exists.
       printf 'OWNED+=(%q)\n' "4|$mark|$table|$prio||||dynamic"
     fi
     if [[ "$want6" == true ]]; then
       printf 'OWNED+=(%q)\n' "6|$mark|$table|$prio|$gw6|$dev6|${a6[0]}|dynamic"
     else
       # Keep the endpoint mark fail-closed for IPv6 even when no IPv6 source exists.
       printf 'OWNED+=(%q)\n' "6|$mark|$table|$prio||||dynamic"
     fi
   fi
   fi
   printf 'CONFIG_FILE=%q\n' "$CONFIG_FILE"
   [[ "$EGRESS_PROBE_FAILURE_THRESHOLD" =~ ^[1-9][0-9]{0,2}$ ]] || die "EGRESS_PROBE_FAILURE_THRESHOLD must be an integer from 1 to 999."
   [[ "$EGRESS_PROBE_RECOVERY_THRESHOLD" =~ ^[1-9][0-9]{0,2}$ ]] || die "EGRESS_PROBE_RECOVERY_THRESHOLD must be an integer from 1 to 999."
   printf 'PROBE_STATE_FILE=%q\n' "$PROBE_STATE_FILE"
   printf 'PROBE_TARGETS4=%q\n' "$EGRESS_PROBE_TARGETS4"
   printf 'PROBE_TARGETS6=%q\n' "$EGRESS_PROBE_TARGETS6"
   printf 'PROBE_FAILURE_THRESHOLD=%q\n' "$EGRESS_PROBE_FAILURE_THRESHOLD"
   printf 'PROBE_RECOVERY_THRESHOLD=%q\n' "$EGRESS_PROBE_RECOVERY_THRESHOLD"
   printf 'SINGBOX_BIN=%q\n' "$BIN"
   [[ "$EGRESS_MODE" == ipv6 ]] && endpoint_allow4=false || endpoint_allow4=true
   [[ "$EGRESS_MODE" == ipv4 ]] && endpoint_allow6=false || endpoint_allow6=true
   printf 'ENDPOINT_ALLOW4=%q\nENDPOINT_ALLOW6=%q\n' "$endpoint_allow4" "$endpoint_allow6"
   cat <<'EGRESS_RUNTIME'
probe_egress(){
 local family="$1" mark="$2" source_addr="$3" targets
 case "$family" in
   4) targets="${PROBE_TARGETS4:-}";;
   6) targets="${PROBE_TARGETS6:-}";;
   *) return 2;;
 esac
 [[ -n "$targets" && -n "$source_addr" ]] || return 1
 python3 - "$family" "$mark" "$source_addr" "$targets" <<'PYPROBE'
import ipaddress
import socket
import sys

family = int(sys.argv[1])
mark = int(sys.argv[2])
source = sys.argv[3]
targets = sys.argv[4].split(",")
af = socket.AF_INET if family == 4 else socket.AF_INET6
for item in targets:
    try:
        if item.startswith("["):
            host, port = item[1:].split("]:", 1)
        else:
            host, port = item.rsplit(":", 1)
        address = ipaddress.ip_address(host)
        if address.version != family:
            continue
        sock = socket.socket(af, socket.SOCK_STREAM)
        try:
            sock.settimeout(2.0)
            sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_MARK", 36), mark)
            bind_address = (source, 0) if family == 4 else (source, 0, 0, 0)
            sock.bind(bind_address)
            destination = (str(address), int(port)) if family == 4 else (str(address), int(port), 0, 0)
            sock.connect(destination)
            raise SystemExit(0)
        finally:
            sock.close()
    except (OSError, ValueError, IndexError):
        continue
raise SystemExit(1)
PYPROBE
}
probe_failure_count(){
 local family="$1" mark="$2"
 [[ -f "$PROBE_STATE_FILE" ]] || { printf '0'; return; }
 awk -F'|' -v f="$family" -v m="$mark" '$1==f && $2==m {n=$3} END{print n+0}' "$PROBE_STATE_FILE"
}
probe_success_count(){
 local family="$1" mark="$2"
 [[ -f "$PROBE_STATE_FILE" ]] || { printf '0'; return; }
 # Older six-column state files remain compatible; an absent seventh column is zero.
 awk -F'|' -v f="$family" -v m="$mark" '$1==f && $2==m {n=$7} END{print n+0}' "$PROBE_STATE_FILE"
}
probe_is_locked(){
 local family="$1" mark="$2"
 [[ -f "$PROBE_STATE_FILE" ]] || return 1
 awk -F'|' -v f="$family" -v m="$mark" '$1==f && $2==m && $6=="true" {found=1} END{exit !found}' "$PROBE_STATE_FILE"
}
write_probe_state(){
 local family="$1" mark="$2" count="$3" result="$4" locked="${5:-false}" successes="${6:-0}" tmp checked_at
 tmp="${PROBE_STATE_FILE}.new"
 checked_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
 mkdir -p "$(dirname "$PROBE_STATE_FILE")"
 if [[ -f "$PROBE_STATE_FILE" ]]; then
   awk -F'|' -v f="$family" -v m="$mark" '!( $1==f && $2==m )' "$PROBE_STATE_FILE" >"$tmp"
 else
   : >"$tmp"
 fi
 printf '%s|%s|%s|%s|%s|%s|%s\n' "$family" "$mark" "$count" "$result" "$checked_at" "$locked" "$successes" >>"$tmp"
 mv -f "$tmp" "$PROBE_STATE_FILE"
}
set_probe_failure_count(){
 write_probe_state "$1" "$2" "$3" failed "${4:-false}" 0
}
clear_probe_failure_count(){
 write_probe_state "$1" "$2" 0 success false
}
delete_working_route(){
 local family="$1" table="$2" gw="$3" dev="$4" addr="$5"
 [[ -n "$dev" && -n "$addr" ]] || return 0
 if [[ -n "$gw" ]]; then
   ip -"$family" route del default via "$gw" dev "$dev" src "$addr" metric 100 proto 99 table "$table" 2>/dev/null || :
 else
   ip -"$family" route del default dev "$dev" src "$addr" metric 100 proto 99 table "$table" 2>/dev/null || :
 fi
}
check_dynamic_egress(){
 local family="$1" mark="$2" table="$3" gw="$4" dev="$5" addr="$6" failures
 if probe_egress "$family" "$mark" "$addr"; then
   clear_probe_failure_count "$family" "$mark"
   return 0
 fi
 failures=$(( $(probe_failure_count "$family" "$mark") + 1 ))
 set_probe_failure_count "$family" "$mark" "$failures"
 if (( failures >= ${PROBE_FAILURE_THRESHOLD:-2} )); then
   set_probe_failure_count "$family" "$mark" "$failures" true
   delete_working_route "$family" "$table" "$gw" "$dev" "$addr"
   echo "IPv$family physical egress probe failed $failures consecutive times; locking the family in blackhole fail-closed state." >&2
   return 2
 fi
 echo "IPv$family physical egress probe failed ($failures/${PROBE_FAILURE_THRESHOLD:-2}); keeping the route during the failure threshold." >&2
 return 1
}
check_locked_egress(){
 local family="$1" mark="$2" addr="$3" failures successes threshold="${PROBE_RECOVERY_THRESHOLD:-2}"
 # The managed mark resolves to blackhole while locked. Probe with mark 0 so
 # the socket uses the host's physical main route rather than its own blackhole.
 if probe_egress "$family" 0 "$addr"; then
   successes=$(( $(probe_success_count "$family" "$mark") + 1 ))
   write_probe_state "$family" "$mark" 0 recovering true "$successes"
   if (( successes >= threshold )); then
     clear_probe_failure_count "$family" "$mark"
     echo "IPv$family physical egress recovered after $successes consecutive successful probes; clearing fail-closed lock." >&2
     return 0
   fi
   echo "IPv$family recovery probe succeeded ($successes/$threshold); retaining blackhole until the recovery threshold is met." >&2
   return 2
 fi
 failures=$(( $(probe_failure_count "$family" "$mark") + 1 ))
 set_probe_failure_count "$family" "$mark" "$failures" true
 echo "IPv$family physical egress remains unavailable; blackhole lock retained (consecutive failures=$failures)." >&2
 return 2
}
discover_default(){
 local family="$1" line dev gw addr
 CURRENT_GW="" CURRENT_DEV="" CURRENT_ADDR=""
 [[ "$family" != 4 || "${ENDPOINT_ALLOW4:-true}" == true ]] || return 1
 [[ "$family" != 6 || "${ENDPOINT_ALLOW6:-true}" == true ]] || return 1
 case "$family" in 4) line=$(ip -4 route show default | head -n1);; 6) line=$(ip -6 route show default | head -n1);; *) return 2;; esac
 [[ -n "$line" ]] || return 1
 dev=$(awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}' <<<"$line")
 gw=$(awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1);exit}}' <<<"$line")
 [[ "$dev" =~ ^[a-zA-Z0-9_.:-]+$ ]] || return 1
 if [[ "$family" == 4 ]]; then addr=$(ip -o -4 addr show dev "$dev" scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)
 else addr=$(ip -o -6 addr show dev "$dev" scope global | awk '!/temporary|deprecated|tentative/{print $4}' | cut -d/ -f1 | head -n1); fi
 [[ -n "$addr" ]] || return 1
 CURRENT_GW="$gw" CURRENT_DEV="$dev" CURRENT_ADDR="$addr"
}
sync_wireguard_config(){
 local family4=false family6=false strategy tmp backup
 [[ -s "$CONFIG_FILE" && -x "$SINGBOX_BIN" ]] || return 0
 while IFS='|' read -r family mark table prio gw dev addr role; do
   [[ "$role" == dynamic && -n "$dev" && -n "$addr" ]] || continue
   [[ "$family" == 4 ]] && family4=true
   [[ "$family" == 6 ]] && family6=true
 done <"$OWNED_FILE"
 if [[ "$family4" == true && "$family6" == true ]]; then strategy=prefer_ipv4
 elif [[ "$family4" == true ]]; then strategy=ipv4_only
 elif [[ "$family6" == true ]]; then strategy=ipv6_only
 else return 0; fi
 tmp=$(mktemp "${CONFIG_FILE}.runtime.XXXXXX")
 backup="${CONFIG_FILE}.runtime.rollback"
 if ! jq --arg strategy "$strategy" 'if any(.endpoints[]?; .tag=="wg-endpoint" and (.domain_resolver? != null)) then (.endpoints[] | select(.tag=="wg-endpoint" and (.domain_resolver? != null)) | .domain_resolver.strategy) = $strategy else . end' "$CONFIG_FILE" >"$tmp"; then rm -f "$tmp"; return 1; fi
 if cmp -s "$CONFIG_FILE" "$tmp"; then rm -f "$tmp"; return 0; fi
 if ! "$SINGBOX_BIN" check -c "$tmp"; then echo "WireGuard runtime config validation failed; keeping previous config." >&2; rm -f "$tmp"; return 1; fi
 cp -a "$CONFIG_FILE" "$backup"
 chmod --reference="$CONFIG_FILE" "$tmp" 2>/dev/null || chmod 0600 "$tmp"
 mv -f "$tmp" "$CONFIG_FILE"
 if systemctl is-active --quiet singbox-H.service; then
   # Queue the restart and let this egress oneshot finish first; the main unit
   # is ordered After=singbox-H-egress.service and must not synchronously wait on it.
   if ! systemctl --no-block restart singbox-H.service; then
     mv -f "$backup" "$CONFIG_FILE"
     rm -f "$backup"
     echo "WireGuard runtime restart could not be queued; restored previous config." >&2
     return 1
   fi
 fi
 rm -f "$backup"
}
cleanup_file(){
 local file="$1" family mark table prio gw dev addr role
 [[ -f "$file" ]] || return 0
 while IFS='|' read -r family mark table prio gw dev addr role; do
   [[ "$family" == 4 || "$family" == 6 ]] || continue
   # Delete only the exact working route recorded in our ownership manifest.
   # A bare "default metric 100" selector could remove another program's route
   # if it shares this table; incomplete dynamic records own no working route.
   if [[ -n "$dev" && -n "$addr" ]]; then
     if [[ -n "$gw" ]]; then
       ip -"$family" route del default via "$gw" dev "$dev" src "$addr" metric 100 proto 99 table "$table" 2>/dev/null || :
     else
       ip -"$family" route del default dev "$dev" src "$addr" metric 100 proto 99 table "$table" 2>/dev/null || :
     fi
   fi
   ip -"$family" route del blackhole default metric 32767 proto 99 table "$table" 2>/dev/null || :
   ip -"$family" rule del priority "$prio" fwmark "$mark" lookup "$table" protocol 99 2>/dev/null || :
 done <"$file"
}
cleanup(){
 if [[ -f "$OWNED_FILE" ]]; then
   cleanup_file "$OWNED_FILE"
   rm -f "$OWNED_FILE"
 fi
 rm -f "${PROBE_STATE_FILE:-${OWNED_FILE}.probe-state}" "${PROBE_STATE_FILE:-${OWNED_FILE}.probe-state}.new"
}
is_owned_resource(){
 local file="$1" family="$2" mark="$3" table="$4" prio="$5"
 [[ -f "$file" ]] && awk -F'|' -v f="$family" -v m="$mark" -v t="$table" -v p="$prio" '$1==f && $2==m && $3==t && $4==p {found=1} END{exit !found}' "$file"
}
preflight(){
 local family="$1" mark="$2" table="$3" prio="$4" old_file="$5" mark_hex rules table_name="" rt_tables_file table_routes
 if is_owned_resource "$old_file" "$family" "$mark" "$table" "$prio"; then return 0; fi
 mark_hex=$(printf '0x%x' "$mark")
 rules=$(ip -"$family" rule show) || {
   echo "Unable to inspect IPv$family policy rules; refusing to allocate mark/table resources." >&2
   return 1
 }
 if grep -Eq "^[[:space:]]*$prio:" <<<"$rules"; then
   echo "Refusing to use occupied IPv$family rule priority $prio." >&2
   return 1
 fi
 if grep -Eq "fwmark ($mark|$mark_hex)(/|[[:space:]])" <<<"$rules"; then
   echo "Refusing to use occupied IPv$family fwmark $mark." >&2
   return 1
 fi
 rt_tables_file="${RT_TABLES_FILE:-/etc/iproute2/rt_tables}"
 if [[ -r "$rt_tables_file" ]]; then
   table_name=$(awk -v id="$table" '$1 !~ /^#/ && $1 == id {print $2; exit}' "$rt_tables_file")
   [[ "$table_name" =~ ^[A-Za-z0-9_.-]+$ ]] || table_name=""
 fi
 if grep -Eq "lookup ($table)([[:space:]]|$)" <<<"$rules" ||
    { [[ -n "$table_name" ]] && grep -Fq "lookup $table_name" <<<"$rules"; }; then
   echo "Refusing to use IPv$family routing table $table${table_name:+ ($table_name)} already referenced by a rule." >&2
   return 1
 fi
 if ! table_routes=$(ip -"$family" route show table "$table" 2>&1); then
   # iproute2 returns exit 1 for an uncreated table on some releases; that is
   # an empty table, not an inspection failure. Other errors fail closed.
   if [[ "$table_routes" == *"FIB table does not exist"* ]]; then
     table_routes=""
   else
     echo "Unable to inspect IPv$family routing table $table; refusing allocation: $table_routes" >&2
     return 1
   fi
 fi
 if [[ -n "$table_routes" ]]; then
   echo "Refusing to use non-empty IPv$family routing table $table." >&2
   return 1
 fi
}
restore_file(){
 local file="$1" family mark table prio gw dev addr mark_hex
 [[ -f "$file" ]] || return 0
 while IFS='|' read -r family mark table prio gw dev addr; do
   [[ "$family" == 4 || "$family" == 6 ]] || continue
   mark_hex=$(printf '0x%x' "$mark")
   ip -"$family" route replace blackhole default metric 32767 proto 99 table "$table"
   if [[ -z "$dev" || -z "$addr" ]]; then
     ip -"$family" route del default metric 100 proto 99 table "$table" 2>/dev/null || :
   elif [[ -n "$gw" ]]; then
     ip -"$family" route replace default via "$gw" dev "$dev" src "$addr" metric 100 proto 99 table "$table"
   else
     ip -"$family" route replace default dev "$dev" src "$addr" metric 100 proto 99 table "$table"
   fi
   if ! ip -"$family" rule show | grep -Eq "fwmark ($mark|$mark_hex) lookup $table([[:space:]]|$)"; then
     ip -"$family" rule add priority "$prio" fwmark "$mark" lookup "$table" protocol 99
   fi
 done <"$file"
}
apply(){
 local entry family mark table prio gw dev addr role tmp old_file obsolete route_line resolved probe_rc
 tmp="${OWNED_FILE}.new"
 old_file="${OWNED_FILE}.rollback"
 obsolete="${OWNED_FILE}.obsolete"
 resolved="${tmp}.resolved"
 mkdir -p "$(dirname "$OWNED_FILE")"
 [[ -f "$OWNED_FILE" ]] && cp -a "$OWNED_FILE" "$old_file" || rm -f "$old_file"
 : >"$tmp"
 # Validate the complete desired set before changing any live resource.
 for entry in "${OWNED[@]}"; do
   IFS='|' read -r family mark table prio gw dev addr <<<"$entry"
   preflight "$family" "$mark" "$table" "$prio" "$old_file"
   printf '%s\n' "$entry" >>"$tmp"
 done
 on_error(){
   local rc=$?
   trap - ERR
   set +e
   # Remove both discovered candidate routes and configured candidate resources.
   # The resolved manifest captures dynamic gateway/device/source changes.
   cleanup_file "$resolved"
   cleanup_file "$tmp"
   restore_file "$old_file"
   if [[ -f "$old_file" ]]; then mv -f "$old_file" "$OWNED_FILE"; else rm -f "$OWNED_FILE"; fi
   rm -f "$tmp" "$tmp.resolved" "$resolved.update" "$obsolete"
   exit "$rc"
 }
 trap on_error ERR
 : >"$resolved"
 while IFS='|' read -r family mark table prio gw dev addr role; do
   if [[ "$role" == dynamic ]]; then
     if discover_default "$family"; then gw="$CURRENT_GW" dev="$CURRENT_DEV" addr="$CURRENT_ADDR"; else gw="" dev="" addr=""; fi
   fi
   # Record the actual discovered tuple before mutating the live routing table.
   # If a later command fails, rollback can remove a partially applied route.
   printf '%s\n' "$family|$mark|$table|$prio|$gw|$dev|$addr|$role" >>"$resolved"
   # Install the fail-closed route and policy rule before attempting the live path.
   # A failed IPv4 route must not roll back a healthy IPv6 path (or vice versa).
   ip -"$family" route replace blackhole default metric 32767 proto 99 table "$table"
   if ! is_owned_resource "$old_file" "$family" "$mark" "$table" "$prio"; then
     ip -"$family" rule add priority "$prio" fwmark "$mark" lookup "$table" protocol 99
   fi
   # While locked, test recovery through the physical main route BEFORE adding
   # any managed working route. A failed probe must never briefly reopen egress.
   if [[ "$role" == dynamic ]] && probe_is_locked "$family" "$mark"; then
     if ! check_locked_egress "$family" "$mark" "$addr"; then
       continue
     fi
   fi
   # An unavailable family must retain only the blackhole route; never fall through to main.
   if [[ -z "$dev" || -z "$addr" ]]; then
     ip -"$family" route del default metric 100 proto 99 table "$table" 2>/dev/null || :
     echo "IPv$family egress unavailable; retaining blackhole fail-closed route." >&2
     continue
   fi
   # Avoid periodic route churn: refresh only when the managed working path differs.
   route_line=$(ip -"$family" route show table "$table" | grep -E '^default ' | grep -v '^default blackhole ' | head -n1 || :)
   if [[ -n "$gw" ]]; then
     if [[ "$route_line" != *"via $gw"* || "$route_line" != *"dev $dev"* || "$route_line" != *"src $addr"* || "$route_line" != *"metric 100"* ]]; then
       if ! ip -"$family" route replace default via "$gw" dev "$dev" src "$addr" metric 100 proto 99 table "$table"; then
         ip -"$family" route del default metric 100 proto 99 table "$table" 2>/dev/null || :
         gw="" dev="" addr=""
         echo "IPv$family egress unavailable; retaining blackhole fail-closed route." >&2
       fi
     fi
   elif [[ "$route_line" != *"dev $dev"* || "$route_line" != *"src $addr"* || "$route_line" != *"metric 100"* ]]; then
     if ! ip -"$family" route replace default dev "$dev" src "$addr" metric 100 proto 99 table "$table"; then
       ip -"$family" route del default metric 100 proto 99 table "$table" 2>/dev/null || :
       gw="" dev="" addr=""
       echo "IPv$family egress unavailable; retaining blackhole fail-closed route." >&2
     fi
   fi
   if [[ "$role" == dynamic && -n "$dev" && -n "$addr" ]]; then
     probe_rc=0
     check_dynamic_egress "$family" "$mark" "$table" "$gw" "$dev" "$addr" || probe_rc=$?
     if (( probe_rc == 2 )); then gw="" dev="" addr=""; fi
   fi
   # Replace the pre-mutation recovery record for this resource instead of
   # appending a duplicate after the final route state is known.
   awk -F'|' -v f="$family" -v m="$mark" '$1 != f || $2 != m' "$resolved" >"$resolved.update"
   printf '%s\n' "$family|$mark|$table|$prio|$gw|$dev|$addr|$role" >>"$resolved.update"
   mv -f "$resolved.update" "$resolved"
 done <"$tmp"
 mv -f "$resolved" "$tmp"
 : >"$obsolete"
 if [[ -f "$old_file" ]]; then
   while IFS='|' read -r family mark table prio gw dev addr; do
     is_owned_resource "$tmp" "$family" "$mark" "$table" "$prio" || printf '%s\n' "$family|$mark|$table|$prio|$gw|$dev|$addr" >>"$obsolete"
   done <"$old_file"
 fi
 cleanup_file "$obsolete"
 mv -f "$tmp" "$OWNED_FILE"
 rm -f "$old_file" "$obsolete"
 sync_wireguard_config || echo "WireGuard endpoint configuration will be retried on the next egress timer run." >&2
 trap - ERR
}
if [[ "${SINGBOX_EGRESS_LIBRARY_ONLY:-0}" != 1 ]]; then
 exec 9>"${OWNED_FILE}.lock"
 flock -n 9 || exit 0
 case "${1:-start}" in cleanup) cleanup ;; start) apply ;; *) exit 2 ;; esac
fi
EGRESS_RUNTIME
 } >"$EGRESS_SCRIPT.new"
 chmod 0750 "$EGRESS_SCRIPT.new"
 write_egress_units
 EGRESS_WANT4="$want4" EGRESS_WANT6="$want6"
}
write_service(){
 cat >"$SERVICE" <<EOF
[Unit]
Description=singbox-H multi-protocol proxy service
After=network-online.target singbox-H-egress.service
Wants=network-online.target
Requires=singbox-H-egress.service

[Service]
Type=simple
User=root
ExecStart=$BIN run -c $CONFIG_FILE
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
ReadWritePaths=$CONFIG_DIR $LOG_DIR $STATE_DIR

[Install]
WantedBy=multi-user.target
EOF
 systemctl daemon-reload
}
validate_service_file(){
 local path="$1" label="$2" resolved
 [[ "$path" == /* ]] || die "$label path must be absolute."
 resolved=$(realpath -e -- "$path") || die "$label file does not exist or cannot be resolved: $path"
 case "$resolved" in
   /home/*|/root/*|/run/user/*)
     die "$label resolves inside a home/runtime directory hidden by ProtectHome=true; move it under /etc (for example /etc/letsencrypt) or $CONFIG_DIR."
     ;;
 esac
 [[ -f "$resolved" && -r "$resolved" ]] || die "$label must resolve to a readable regular file."
 printf '%s' "$resolved"
}
prompt_secret(){ local prompt="$1" value; read -r -s -p "$prompt" value; echo >&2; printf '%s' "$value"; }
build_inbound(){
 local type="$1" port="$2" tag="in-$2" listen="${LISTEN_ADDRESS:-::}" username password uuid method ws cert key
 local obj
 valid_port "$port" || die "Invalid port: $port"
 case "$type" in
   socks|http)
     read -r -p "是否启用身份验证？[默认是，输入 n 禁用]：" answer
     if [[ ! "$answer" =~ ^[Nn]$ ]]; then
       read -r -p "用户名：" username; password=$(prompt_secret "密码：")
       [[ -n "$username" && -n "$password" ]] || die "Username/password cannot be empty."
       obj=$(jq -n --arg type "$type" --arg tag "$tag" --arg listen "$listen" --argjson port "$port" --arg u "$username" --arg p "$password" '{type:$type,tag:$tag,listen:$listen,listen_port:$port,users:[{username:$u,password:$p}]}')
     else
       obj=$(jq -n --arg type "$type" --arg tag "$tag" --arg listen "$listen" --argjson port "$port" '{type:$type,tag:$tag,listen:$listen,listen_port:$port}')
     fi ;;
   vmess|vless)
     read -r -p "UUID（留空自动生成）：" uuid; uuid="${uuid:-$(cat /proc/sys/kernel/random/uuid)}"
     read -r -p "WebSocket 路径（留空不启用）：" ws
     obj=$(jq -n --arg type "$type" --arg tag "$tag" --arg listen "$listen" --arg uuid "$uuid" --arg name "user-$port" --arg ws "$ws" --argjson port "$port" '
       {type:$type,tag:$tag,listen:$listen,listen_port:$port,users:[(if $type=="vmess" then {name:$name,uuid:$uuid,alterId:0} else {name:$name,uuid:$uuid} end)]} +
       (if $ws=="" then {} else {transport:{type:"ws",path:(if ($ws|startswith("/")) then $ws else "/"+$ws end)}} end)')
     ;;
   trojan|anytls)
     password=$(prompt_secret "密码："); [[ -n "$password" ]] || die "Password cannot be empty."
     obj=$(jq -n --arg type "$type" --arg tag "$tag" --arg listen "$listen" --arg p "$password" --arg name "user-$port" --argjson port "$port" '{type:$type,tag:$tag,listen:$listen,listen_port:$port,users:[{name:$name,password:$p}]}')
     ;;
   shadowsocks)
     read -r -p "加密算法 [默认 aes-128-gcm]：" method; method="${method:-aes-128-gcm}"
     password=$(prompt_secret "密码："); [[ -n "$password" ]] || die "Password cannot be empty."
     obj=$(jq -n --arg tag "$tag" --arg listen "$listen" --arg method "$method" --arg p "$password" --argjson port "$port" '{type:"shadowsocks",tag:$tag,listen:$listen,listen_port:$port,method:$method,password:$p}')
     ;;
   hysteria2|tuic)
     read -r -p "UUID（留空自动生成；TUIC 使用 UUID）：" uuid; uuid="${uuid:-$(cat /proc/sys/kernel/random/uuid)}"
     password=$(prompt_secret "密码："); [[ -n "$password" ]] || die "Password cannot be empty."
     if [[ "$type" == hysteria2 ]]; then
       obj=$(jq -n --arg tag "$tag" --arg listen "$listen" --arg p "$password" --arg name "user-$port" --argjson port "$port" '{type:"hysteria2",tag:$tag,listen:$listen,listen_port:$port,users:[{name:$name,password:$p}]}')
     else
       obj=$(jq -n --arg tag "$tag" --arg listen "$listen" --arg u "$uuid" --arg p "$password" --arg name "user-$port" --argjson port "$port" '{type:"tuic",tag:$tag,listen:$listen,listen_port:$port,users:[{name:$name,uuid:$u,password:$p}],congestion_control:"bbr",zero_rtt_handshake:false}')
     fi ;;
   *) die "Unsupported inbound protocol: $type";;
 esac
 # TLS server protocols require explicit certificate and key; never generate insecure defaults.
 case "$type" in trojan|vless|hysteria2|tuic|anytls)
   read -r -p "TLS 证书文件路径：" cert
   read -r -p "TLS 私钥文件路径：" key
   cert=$(validate_service_file "$cert" "TLS certificate")
   key=$(validate_service_file "$key" "TLS private key")
   obj=$(jq --arg cert "$cert" --arg key "$key" '. + {tls:{enabled:true,certificate_path:$cert,key_path:$key}}' <<<"$obj")
   ;;
 esac
 printf '%s' "$obj"
}
build_outbound_template(){
 local type="$1" server port user pass uuid method sni tls_choice ws flow obj
 if [[ "$type" == direct ]]; then jq -n '{type:"direct",tag:"outbound-template"}'; return; fi
 read -r -p "上游服务器地址（IP 或域名）：" server
 [[ "$server" =~ ^[A-Za-z0-9._:-]+$ ]] || die "Invalid upstream server address."
 read -r -p "上游服务器端口：" port; valid_port "$port" || die "Invalid upstream port."; port=$((10#$port))
 case "$type" in
   socks|http)
     obj=$(jq -n --arg type "$type" --arg server "$server" --argjson port "$port" '{type:$type,tag:"outbound-template",server:$server,server_port:$port}')
     read -r -p "是否启用上游身份验证？[默认否]：" tls_choice
     if [[ "$tls_choice" =~ ^[Yy]$ ]]; then read -r -p "用户名：" user; pass=$(prompt_secret "密码："); [[ -n "$user" && -n "$pass" ]] || die "Credentials cannot be empty."; obj=$(jq --arg u "$user" --arg p "$pass" '. + {username:$u,password:$p}' <<<"$obj"); fi
     if [[ "$type" == http ]]; then read -r -p "HTTPS 代理是否启用 TLS？[默认否]：" tls_choice; if [[ "$tls_choice" =~ ^[Yy]$ ]]; then read -r -p "TLS 服务器名称 [默认 ${server}]：" sni; sni="${sni:-$server}"; obj=$(jq --arg sni "$sni" '. + {tls:{enabled:true,server_name:$sni}}' <<<"$obj"); fi; fi ;;
   shadowsocks)
     read -r -p "加密算法 [默认 aes-128-gcm]：" method; method="${method:-aes-128-gcm}"; pass=$(prompt_secret "Shadowsocks 密码："); [[ -n "$pass" ]] || die "Password cannot be empty."
     obj=$(jq -n --arg server "$server" --arg method "$method" --arg p "$pass" --argjson port "$port" '{type:"shadowsocks",tag:"outbound-template",server:$server,server_port:$port,method:$method,password:$p}') ;;
   vmess|vless)
     read -r -p "UUID：" uuid; [[ -n "$uuid" ]] || die "UUID cannot be empty."
     obj=$(jq -n --arg type "$type" --arg server "$server" --arg uuid "$uuid" --argjson port "$port" '{type:$type,tag:"outbound-template",server:$server,server_port:$port,uuid:$uuid}')
     if [[ "$type" == vmess ]]; then obj=$(jq '. + {security:"auto",alter_id:0}' <<<"$obj"); fi
     read -r -p "是否启用 TLS？[默认是，输入 n 禁用]：" tls_choice; if [[ ! "$tls_choice" =~ ^[Nn]$ ]]; then read -r -p "TLS 服务器名称 [默认 ${server}]：" sni; sni="${sni:-$server}"; obj=$(jq --arg sni "$sni" '. + {tls:{enabled:true,server_name:$sni}}' <<<"$obj"); fi
     read -r -p "WebSocket 路径（留空使用 TCP）：" ws; if [[ -n "$ws" ]]; then [[ "$ws" == /* ]] || ws="/$ws"; obj=$(jq --arg ws "$ws" '. + {transport:{type:"ws",path:$ws}}' <<<"$obj"); fi
     flow=""
     if [[ "$type" == vless ]]; then read -r -p "VLESS 流控（留空不启用，可选 xtls-rprx-vision）：" flow; fi
       if [[ -n "$flow" ]]; then
         [[ "$flow" == xtls-rprx-vision ]] || die "Unsupported VLESS flow."
         jq -e '.tls.enabled == true' <<<"$obj" >/dev/null || die "VLESS Vision flow requires TLS."
         obj=$(jq --arg flow "$flow" '. + {flow:$flow}' <<<"$obj")
       fi ;;
   trojan|hysteria2|tuic|anytls)
     pass=$(prompt_secret "上游密码："); [[ -n "$pass" ]] || die "Password cannot be empty."
     if [[ "$type" == tuic ]]; then read -r -p "上游 UUID：" uuid; [[ -n "$uuid" ]] || die "TUIC UUID cannot be empty."; obj=$(jq -n --arg server "$server" --arg uuid "$uuid" --arg p "$pass" --argjson port "$port" '{type:"tuic",tag:"outbound-template",server:$server,server_port:$port,uuid:$uuid,password:$p}')
     elif [[ "$type" == hysteria2 ]]; then obj=$(jq -n --arg server "$server" --arg p "$pass" --argjson port "$port" '{type:"hysteria2",tag:"outbound-template",server:$server,server_port:$port,password:$p}')
     else obj=$(jq -n --arg type "$type" --arg server "$server" --arg p "$pass" --argjson port "$port" '{type:$type,tag:"outbound-template",server:$server,server_port:$port,password:$p}'); fi
     read -r -p "TLS 服务器名称 [默认 ${server}]：" sni; sni="${sni:-$server}"; obj=$(jq --arg sni "$sni" '. + {tls:{enabled:true,server_name:$sni}}' <<<"$obj") ;;
   *) die "Unsupported upstream protocol: $type" ;;
 esac
 printf "%s" "$obj"
}

build_wireguard_endpoint(){
 local tag="wg-endpoint" private_key local_address mtu keepalive listen_port address resolver_strategy=""
 local peer_count peer_index server port public_key psk allowed_ips peer_obj
 local -a addresses=() allowed=() all_allowed=() peer_configs=()
 local has4=false has6=false
 private_key=$(prompt_secret "本地 WireGuard 私钥（Base64）：")
 [[ -n "$private_key" ]] || die "Local WireGuard private key is required."
 python3 - "$private_key" <<'PY'
import base64,sys
try:
 if len(base64.b64decode(sys.argv[1],validate=True)) != 32: raise ValueError()
except Exception:
 raise SystemExit("WireGuard private key must be valid base64-encoded 32-byte key.")
PY
 read -r -p "本地隧道地址（多个 CIDR 用逗号分隔，例如 10.66.0.2/32,fd66::2/128）：" local_address
 IFS=',' read -r -a addresses <<<"$local_address"
 (("${#addresses[@]}" > 0)) || die "At least one WireGuard interface address is required."
 for address in "${addresses[@]}"; do
   address="${address//[[:space:]]/}"
   case "${address%%/*}" in *:*) has6=true;; *) has4=true;; esac
 done
 python3 - "${addresses[@]}" <<'PY'
import ipaddress,sys
try:
 for value in sys.argv[1:]: ipaddress.ip_interface(value.strip())
except ValueError as e: raise SystemExit(f"Invalid WireGuard interface address: {e}")
PY
 read -r -p "WireGuard 监听 UDP 端口（WireGuard 入站必填）：" listen_port
 if [[ "$INBOUND_TYPE" == wireguard && -z "$listen_port" ]]; then die "WireGuard inbound requires a listen UDP port."; fi
 if [[ -n "$listen_port" ]]; then
   valid_port "$listen_port" || die "Invalid WireGuard listen port."
   listen_port=$((10#$listen_port))
   if (( listen_port >= START_PORT && listen_port <= START_PORT + PORT_COUNT - 1 )); then die "WireGuard listen port overlaps the proxy listener port range."; fi
   if command -v ss >/dev/null 2>&1 && ss -H -lun 2>/dev/null | awk -v p="$listen_port" '$5 ~ (":" p "$") {found=1} END{exit !found}'; then die "WireGuard listen UDP port 已被占用。"; fi
 fi
 read -r -p "WireGuard MTU [默认 1408]：" mtu; mtu="${mtu:-1408}"
 [[ "$mtu" =~ ^[0-9]+$ ]] && ((10#$mtu>=576 && 10#$mtu<=9000)) || die "WireGuard MTU must be 576..9000."
 mtu=$((10#$mtu))
 read -r -p "持久保活间隔秒数 [默认 25]：" keepalive; keepalive="${keepalive:-25}"
 [[ "$keepalive" =~ ^[0-9]+$ ]] && ((10#$keepalive<=65535)) || die "Invalid WireGuard keepalive interval."
 keepalive=$((10#$keepalive))
 if [[ "$INBOUND_TYPE" == wireguard && "$OUTBOUND_TYPE" != wireguard ]]; then
   read -r -p "WireGuard 客户端 Peer 数量 [默认 1]：" peer_count
   peer_count="${peer_count:-1}"
 else
   peer_count=1
 fi
 [[ "$peer_count" =~ ^[0-9]+$ ]] || die "WireGuard peer count must be numeric."
 peer_count=$((10#$peer_count))
 ((peer_count>=1 && peer_count<=256)) || die "WireGuard peer count must be 1..256."
 for ((peer_index=1;peer_index<=peer_count;peer_index++)); do
   server="" port=""
   read -r -p "Peer $peer_index 对端地址（服务端 Peer 留空）：" server
   read -r -p "Peer $peer_index UDP 端口（服务端 Peer 留空）：" port
   if [[ -n "$server" || -n "$port" ]]; then
     [[ -n "$server" && -n "$port" ]] || die "Peer $peer_index endpoint and UDP port must be provided together."
     python3 - "$server" <<'PY'
import ipaddress,re,sys
value=sys.argv[1]
try:
 ipaddress.ip_address(value)
except ValueError:
 name=value[:-1] if value.endswith(".") else value
 if len(name)>253 or not name or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",part) for part in name.split(".")):
  raise SystemExit("WireGuard peer endpoint must be an IP address or valid DNS hostname.")
PY
     if python3 - "$server" <<'PY'
import ipaddress,sys
try: ipaddress.ip_address(sys.argv[1])
except ValueError: raise SystemExit(1)
PY
     then :; else
       WIREGUARD_NEEDS_BOOTSTRAP_DNS=true
       if [[ "${EGRESS_WANT4:-false}" == true && "${EGRESS_WANT6:-false}" == true ]]; then resolver_strategy=prefer_ipv4
       elif [[ "${EGRESS_WANT4:-false}" == true ]]; then resolver_strategy=ipv4_only
       elif [[ "${EGRESS_WANT6:-false}" == true ]]; then resolver_strategy=ipv6_only
       else die "WireGuard hostname endpoint requires at least one usable IP egress family."; fi
     fi
     valid_port "$port" || die "Invalid WireGuard peer port."
     port=$((10#$port))
   elif [[ "$OUTBOUND_TYPE" == wireguard ]]; then
     die "A peer endpoint and UDP port are required for WireGuard outbound."
   fi
   public_key=$(prompt_secret "Peer $peer_index 公钥（Base64）：")
   [[ -n "$public_key" ]] || die "Peer $peer_index public key is required."
   python3 - "$public_key" <<'PY'
import base64,sys
try:
 if len(base64.b64decode(sys.argv[1],validate=True)) != 32: raise ValueError()
except Exception:
 raise SystemExit("WireGuard peer public key must be valid base64-encoded 32-byte key.")
PY
   for peer_obj in "${peer_configs[@]}"; do
     [[ "$(jq -r '.public_key' <<<"$peer_obj")" != "$public_key" ]] || die "Duplicate WireGuard peer public key."
   done
   psk=$(prompt_secret "Peer $peer_index 预共享密钥（留空不启用）：")
   if [[ -n "$psk" ]]; then
     python3 - "$psk" <<'PY'
import base64,sys
try:
 if len(base64.b64decode(sys.argv[1],validate=True)) != 32: raise ValueError()
except Exception:
 raise SystemExit("WireGuard preshared key must be a base64-encoded 32-byte key.")
PY
   fi
   read -r -p "Peer $peer_index AllowedIPs（CIDR 用逗号分隔；留空使用已配置地址族的默认路由）：" allowed_ips
   if [[ -z "$allowed_ips" ]]; then
     if [[ "$INBOUND_TYPE" == wireguard && "$OUTBOUND_TYPE" != wireguard ]]; then
       die "Server-side WireGuard requires explicit AllowedIPs for every client peer."
     fi
     [[ "$has4" != true ]] || allowed_ips="0.0.0.0/0"
     if [[ "$has6" == true ]]; then [[ -z "$allowed_ips" ]] || allowed_ips+=","; allowed_ips+="::/0"; fi
   fi
   IFS=',' read -r -a allowed <<<"$allowed_ips"
   python3 - "$has4" "$has6" "${all_allowed[@]}" -- "${allowed[@]}" <<'PY' || die "Invalid or overlapping AllowedIPs for WireGuard peer $peer_index."
import ipaddress,sys
has4,has6=sys.argv[1:3]
args=sys.argv[3:]
if "--" not in args: raise SystemExit("Internal AllowedIPs validation error")
split=args.index("--")
previous=args[:split]
current=args[split+1:]
try:
 nets=[]
 for value in previous+current:
  net=ipaddress.ip_network(value.strip(),strict=False)
  if net.version==4 and has4!="true": raise ValueError(f"IPv4 AllowedIPs {value} require an IPv4 local tunnel address")
  if net.version==6 and has6!="true": raise ValueError(f"IPv6 AllowedIPs {value} require an IPv6 local tunnel address")
  nets.append((value,net))
 for i,(value,net) in enumerate(nets):
  for other_value,other in nets[:i]:
   if net.version==other.version and net.overlaps(other):
    raise ValueError(f"AllowedIPs overlap across WireGuard peers: {other_value} and {value}")
except ValueError as e:
 raise SystemExit(f"Invalid WireGuard AllowedIPs configuration: {e}")
PY
   for address in "${allowed[@]}"; do all_allowed+=("${address//[[:space:]]/}"); done
   peer_obj=$(jq -n --arg server "$server" --arg port "$port" --arg public "$public_key" --arg psk "$psk" --argjson allowed "$(printf '%s\n' "${allowed[@]}" | jq -R 'gsub("^\\s+|\\s+$";"")' | jq -s .)" --argjson keepalive "$keepalive" '
     {public_key:$public,allowed_ips:$allowed,persistent_keepalive_interval:$keepalive} +
     (if $psk=="" then {} else {pre_shared_key:$psk} end) +
     (if $server=="" then {} else {address:$server,port:($port|tonumber)} end)')
   peer_configs+=("$peer_obj")
 done
 local mark="$(proxy_resource_mark "$PORT_COUNT")"
 jq -n --arg tag "$tag" --arg private "$private_key" \
   --argjson addresses "$(printf '%s\n' "${addresses[@]}" | jq -R 'gsub("^\\s+|\\s+$";"")' | jq -s .)" \
   --argjson peers "$(printf '%s\n' "${peer_configs[@]}" | jq -s .)" \
   --argjson mtu "$mtu" --argjson mark "$mark" --arg listen "$listen_port" \
   --argjson needsBootstrap "$WIREGUARD_NEEDS_BOOTSTRAP_DNS" --arg resolverStrategy "$resolver_strategy" \
   '{
      type:"wireguard",tag:$tag,system:false,mtu:$mtu,address:$addresses,private_key:$private,peers:$peers
    } +
    (if $listen=="" then {} else . + {listen_port:($listen|tonumber)} end) +
    {routing_mark:$mark} +
    (if $needsBootstrap then {domain_resolver:{server:"wg-bootstrap",strategy:$resolverStrategy}} else {} end)'
}

create_config(){
 local type="$INBOUND_TYPE" port="$START_PORT" count="$PORT_COUNT" i obj tag outbound mark addr4 addr6 wireguard_endpoint="" protocol_objects=""
 local -a inbounds=() outbounds=() rules=() endpoints=() a4=() a6=()
 local outbound_template
 WIREGUARD_NEEDS_BOOTSTRAP_DNS=false
 if [[ -n "${CONFIG_MODEL_FILE:-}" ]]; then
   protocol_objects=$(python3 "$SCRIPT_DIR/scripts/singbox-H-config-renderer.py" "$CONFIG_MODEL_FILE" \
     --wireguard-routing-mark "$(proxy_resource_mark "$PORT_COUNT")") || die "Python protocol rendering failed; no configuration was applied."
   outbound_template=$(jq -c '.outbound_template' <<<"$protocol_objects")
   wireguard_endpoint=$(jq -c '.wireguard_endpoint // empty' <<<"$protocol_objects")
   if [[ -n "$wireguard_endpoint" ]]; then
     if jq -e 'has("domain_resolver")' <<<"$wireguard_endpoint" >/dev/null; then
       WIREGUARD_NEEDS_BOOTSTRAP_DNS=true
     fi
     endpoints+=("$wireguard_endpoint")
   fi
 else
   if [[ "$INBOUND_TYPE" == wireguard || "$OUTBOUND_TYPE" == wireguard ]]; then
     wireguard_endpoint=$(build_wireguard_endpoint)
     # Command substitution runs the builder in a subshell; derive the bootstrap
     # requirement from its returned endpoint instead of relying on lost globals.
     if jq -e 'has("domain_resolver")' <<<"$wireguard_endpoint" >/dev/null; then
       WIREGUARD_NEEDS_BOOTSTRAP_DNS=true
     fi
     endpoints+=("$wireguard_endpoint")
   fi
   if [[ "$OUTBOUND_TYPE" == wireguard ]]; then
     outbound_template=$(jq -n '{type:"direct",tag:"wg-peer-egress"}')
   else
     outbound_template=$(build_outbound_template "$OUTBOUND_TYPE")
   fi
 fi
 if [[ "$OUTBOUND_TYPE" == wireguard ]]; then
   outbounds+=("$outbound_template")
 fi
 for ((i=0;i<count;i++)); do
   tag="in-$((10#$port+i))"; mark="$(proxy_resource_mark "$i")"
   if [[ "$INBOUND_TYPE" != wireguard ]]; then
     if [[ -n "${CONFIG_MODEL_FILE:-}" ]]; then
       obj=$(jq -c --argjson index "$i" '.inbounds[$index]' <<<"$protocol_objects")
       [[ -n "$obj" && "$obj" != null ]] || die "Python renderer omitted inbound index $i."
     else
       obj=$(build_inbound "$type" "$((10#$port+i))")
     fi
     inbounds+=("$obj")
   fi
   if [[ "$OUTBOUND_TYPE" == wireguard && "$INBOUND_TYPE" != wireguard ]]; then
     rules+=("$(jq -n --arg in "$tag" '{inbound:[$in],action:"route",outbound:"wg-endpoint"}')")
     continue
   fi
   if [[ "$INBOUND_TYPE" == wireguard && "$OUTBOUND_TYPE" == wireguard ]]; then
     continue
   fi
   outbound=$(jq --arg tag "out-$((10#$port+i))" --argjson mark "$mark" '.tag=$tag | . + {routing_mark:$mark}' <<<"$outbound_template")
   if [[ "${EGRESS_WANT4:-false}" == true ]]; then
     collect_addresses 4 "$EGRESS_IPV4" "$DEV4" a4
     addr4="${a4[$((i % ${#a4[@]}))]}"
     outbound=$(jq --arg addr "$addr4" '. + {inet4_bind_address:$addr}' <<<"$outbound")
   fi
   if [[ "${EGRESS_WANT6:-false}" == true ]]; then
     collect_addresses 6 "$EGRESS_IPV6" "$DEV6" a6
     addr6="${a6[$((i % ${#a6[@]}))]}"
     outbound=$(jq --arg addr "$addr6" '. + {inet6_bind_address:$addr}' <<<"$outbound")
   fi
   outbounds+=("$outbound")
   if [[ "$INBOUND_TYPE" != wireguard ]]; then
     if [[ "${EGRESS_WANT4:-false}" != true ]]; then
       rules+=("$(jq -n --arg in "$tag" '{inbound:[$in],ip_version:4,action:"reject"}')")
     fi
     if [[ "${EGRESS_WANT6:-false}" != true ]]; then
       rules+=("$(jq -n --arg in "$tag" '{inbound:[$in],ip_version:6,action:"reject"}')")
     fi
     rules+=("$(jq -n --arg in "$tag" --arg out "out-$((10#$port+i))" '{inbound:[$in],action:"route",outbound:$out}')")
   fi
 done
 if [[ "$INBOUND_TYPE" == wireguard ]]; then
   if [[ "$OUTBOUND_TYPE" == wireguard ]]; then
     rules+=("$(jq -n '{inbound:["wg-endpoint"],action:"route",outbound:"wg-peer-egress"}')")
   else
     rules+=("$(jq -n --arg out "out-$START_PORT" '{inbound:["wg-endpoint"],action:"route",outbound:$out}')")
   fi
 elif [[ "$OUTBOUND_TYPE" == wireguard ]]; then
   rules+=("$(jq -n '{inbound:["wg-endpoint"],action:"route",outbound:"wg-peer-egress"}')")
 fi
 jq -n --argjson inbounds "$(printf '%s\n' "${inbounds[@]}" | jq -s .)" \
   --argjson outbounds "$(printf '%s\n' "${outbounds[@]}" | jq -s .)" \
   --argjson endpoints "$(printf '%s\n' "${endpoints[@]}" | jq -s .)" \
   --argjson rules "$(printf '%s\n' "${rules[@]}" | jq -s .)" \
   --argjson needsBootstrap "$WIREGUARD_NEEDS_BOOTSTRAP_DNS" \
   '{log:{level:"info",timestamp:true},inbounds:$inbounds,endpoints:$endpoints,outbounds:($outbounds + [{type:"block",tag:"block"}]),route:{rules:$rules,final:"block",auto_detect_interface:false}} + (if $needsBootstrap then {dns:{servers:[{type:"local",tag:"wg-bootstrap",prefer_go:false}],final:"wg-bootstrap"}} else {} end)' >"$CONFIG_FILE"
 chmod 0600 "$CONFIG_FILE"
 "$BIN" check -c "$CONFIG_FILE" || die "sing-box config validation failed; previous config remains backed up."
}
backup_config(){
 if [[ -f "$CONFIG_FILE" ]]; then
   cp -a "$CONFIG_FILE" "$CONFIG_FILE.bak.$(date +%Y%m%d%H%M%S)"
 fi
}

TRANSACTION_DIR=""
TRANSACTION_COMMITTED=false
acquire_apply_lock(){
 mkdir -p "$STATE_DIR"
 command -v flock >/dev/null 2>&1 || { log ERROR "flock is required for safe concurrent apply control."; return 1; }
 if [[ -n "${SINGBOX_H_APPLY_LOCK_FD:-}" ]]; then
   [[ "$SINGBOX_H_APPLY_LOCK_FD" =~ ^[0-9]+$ ]] || { log ERROR "Inherited apply lock descriptor is invalid."; return 1; }
   [[ -e "/proc/self/fd/$SINGBOX_H_APPLY_LOCK_FD" ]] || { log ERROR "Inherited apply lock descriptor is not open."; return 1; }
   [[ -f "/proc/self/fd/$SINGBOX_H_APPLY_LOCK_FD" ]] || { log ERROR "Inherited apply lock descriptor must reference a regular file."; return 1; }
   APPLY_LOCK_FD="$SINGBOX_H_APPLY_LOCK_FD"
   if ! flock -n "$APPLY_LOCK_FD"; then
     APPLY_LOCK_FD=""
     log ERROR "Inherited apply lock is held by another transaction."
     return 1
   fi
   return 0
 fi
 exec {APPLY_LOCK_FD}>"$STATE_DIR/apply.lock" || return 1
 chmod 0600 "$STATE_DIR/apply.lock"
 if ! flock -n "$APPLY_LOCK_FD"; then
   exec {APPLY_LOCK_FD}>&-
   APPLY_LOCK_FD=""
   log ERROR "Another singbox-H configuration transaction is already running."
   return 1
 fi
}
release_apply_lock(){
 if [[ -n "$APPLY_LOCK_FD" ]]; then
   exec {APPLY_LOCK_FD}>&-
   APPLY_LOCK_FD=""
 fi
}
snapshot_managed_file(){
 local path="$1" name="$2"
 if [[ -e "$path" ]]; then
   cp -a "$path" "$TRANSACTION_DIR/$name"
   : >"$TRANSACTION_DIR/$name.present"
 else
   : >"$TRANSACTION_DIR/$name.absent"
 fi
}
begin_transaction(){
 acquire_apply_lock || die "Unable to acquire the singbox-H apply lock."
 TRANSACTION_DIR=$(mktemp -d "$STATE_DIR/apply.XXXXXX")
 chmod 0700 "$TRANSACTION_DIR"
 snapshot_managed_file "$CONFIG_FILE" config
 snapshot_managed_file "$EGRESS_SCRIPT" egress-script
 snapshot_managed_file "$EGRESS_SERVICE" egress-service
 snapshot_managed_file "$EGRESS_TIMER" egress-timer
 snapshot_managed_file "$SERVICE" service
 snapshot_managed_file "$STATE_DIR/egress-owned.tsv" egress-owned
 snapshot_managed_file "$STATE_DIR/services-v2.json" services-v2
 systemctl is-active --quiet singbox-H.service && echo active >"$TRANSACTION_DIR/main.active" || :
 systemctl is-active --quiet singbox-H-egress.service && echo active >"$TRANSACTION_DIR/egress.active" || :
 systemctl is-active --quiet singbox-H-egress.timer && echo active >"$TRANSACTION_DIR/timer.active" || :
 systemctl is-enabled singbox-H.service >"$TRANSACTION_DIR/main.enabled" 2>/dev/null || echo disabled >"$TRANSACTION_DIR/main.enabled"
 systemctl is-enabled singbox-H-egress.service >"$TRANSACTION_DIR/egress.enabled" 2>/dev/null || echo disabled >"$TRANSACTION_DIR/egress.enabled"
 systemctl is-enabled singbox-H-egress.timer >"$TRANSACTION_DIR/timer.enabled" 2>/dev/null || echo disabled >"$TRANSACTION_DIR/timer.enabled"
 trap 'rollback_transaction $?' EXIT
 # Stop the periodic worker before replacing its script or route ownership state.
 # systemctl stop waits for an active oneshot to finish.
 systemctl stop singbox-H-egress.timer || die "Unable to stop egress timer before configuration transaction."
 systemctl stop singbox-H-egress.service || die "Unable to stop egress worker before configuration transaction."
}
restore_managed_file(){
 local name="$1" path="$2"
 if [[ -f "$TRANSACTION_DIR/$name.present" ]]; then
   cp -a "$TRANSACTION_DIR/$name" "$path"
 else
   rm -f "$path"
 fi
}
restore_unit_enablement(){
 local unit="$1" state_file="$2" state
 state=$(cat "$state_file" 2>/dev/null || echo disabled)
 case "$state" in
   enabled|enabled-runtime|linked|linked-runtime) systemctl enable "$unit" >/dev/null 2>&1 || : ;;
   masked|masked-runtime) systemctl mask "$unit" >/dev/null 2>&1 || : ;;
   *) systemctl disable "$unit" >/dev/null 2>&1 || : ;;
 esac
}
rollback_transaction(){
 local rc="${1:-1}"
 [[ -n "$TRANSACTION_DIR" && "$TRANSACTION_COMMITTED" != true && -d "$TRANSACTION_DIR" ]] || return 0
 trap - EXIT
 set +e
 systemctl stop singbox-H-egress.timer >/dev/null 2>&1
 systemctl stop singbox-H.service >/dev/null 2>&1
 # A timer may already have launched its oneshot; stop it before route cleanup.
 systemctl stop singbox-H-egress.service >/dev/null 2>&1
 # Remove routes created by the failed candidate before restoring prior ownership,
 # but only after its egress apply completed successfully. A failed egress script
 # rolls itself back; before activation the live script is still old.
 if [[ -f "$TRANSACTION_DIR/egress-started" && -x "$EGRESS_SCRIPT" ]]; then
   "$EGRESS_SCRIPT" cleanup >/dev/null 2>&1 || :
 fi
 restore_managed_file egress-owned "$STATE_DIR/egress-owned.tsv"
 restore_managed_file services-v2 "$STATE_DIR/services-v2.json"
 restore_managed_file config "${CONFIG_DIR}/config.json"
 rm -f "${CONFIG_DIR}/config.json.new" "$EGRESS_SCRIPT.new"
 restore_managed_file egress-script "$EGRESS_SCRIPT"
 restore_managed_file egress-service "$EGRESS_SERVICE"
 restore_managed_file egress-timer "$EGRESS_TIMER"
 restore_managed_file service "$SERVICE"
 systemctl daemon-reload >/dev/null 2>&1
 restore_unit_enablement singbox-H-egress.service "$TRANSACTION_DIR/egress.enabled"
 restore_unit_enablement singbox-H-egress.timer "$TRANSACTION_DIR/timer.enabled"
 restore_unit_enablement singbox-H.service "$TRANSACTION_DIR/main.enabled"
 if [[ -f "$TRANSACTION_DIR/timer.active" ]]; then
   systemctl start singbox-H-egress.timer >/dev/null 2>&1
 else
   systemctl stop singbox-H-egress.timer >/dev/null 2>&1
 fi
 if [[ -f "$TRANSACTION_DIR/egress.active" ]]; then
   systemctl restart singbox-H-egress.service >/dev/null 2>&1
 else
   systemctl stop singbox-H-egress.service >/dev/null 2>&1
 fi
 if [[ -f "$TRANSACTION_DIR/main.active" ]]; then
   systemctl restart singbox-H.service >/dev/null 2>&1
 else
   systemctl stop singbox-H.service >/dev/null 2>&1
 fi
 rm -rf "$TRANSACTION_DIR"
 TRANSACTION_DIR=""
 release_apply_lock
 if (( rc != 0 )); then log ERROR "Apply failed; previous config, routing unit, and service state were restored where possible."; fi
 return 0
}
commit_transaction(){
 TRANSACTION_COMMITTED=true
 trap - EXIT
 [[ -z "$TRANSACTION_DIR" ]] || rm -rf "$TRANSACTION_DIR"
 TRANSACTION_DIR=""
 release_apply_lock
}
install_service(){
 if [[ "${SINGBOX_H_TEST_MODE:-0}" == 1 ]]; then
   need jq; need python3; need ip; need systemctl; need flock
   mkdir -p "$CONFIG_DIR" "$LOG_DIR" "$STATE_DIR" "$(dirname "$SERVICE")" "$(dirname "$EGRESS_SERVICE")" "$(dirname "$EGRESS_TIMER")"
   chmod 0700 "$CONFIG_DIR" "$STATE_DIR"
   [[ -x "$BIN" ]] || die "Test mode requires an executable SINGBOX_H_BIN."
   return 0
 fi
 install_dependencies
 need curl; need jq; need ip; need python3; need sha256sum; need tar; need systemctl; need flock
 mkdir -p "$CONFIG_DIR" "$LOG_DIR" "$STATE_DIR" "$(dirname "$SERVICE")" "$(dirname "$EGRESS_SERVICE")" "$(dirname "$EGRESS_TIMER")"
 chmod 0700 "$CONFIG_DIR" "$STATE_DIR"
 [[ -x "$BIN" ]] || install_singbox
}
print_wireguard_log_category(){
 local label="$1" pattern="$2" logs="$3" matches=""
 printf '    %s: ' "$label"
 if [[ -n "$logs" ]]; then
   matches=$(grep -Ei "$pattern" <<<"$logs" | tail -n 5 || true)
 fi
 if [[ -n "$matches" ]]; then
   printf '\n'
   while IFS= read -r line; do printf '      %s\n' "$line"; done <<<"$matches"
 else
   printf 'no matching events in recent log window\n'
 fi
}
diagnose_wireguard(){
 local family mark table prio gw dev addr role mark_hex probe_record probe_count probe_result probe_time
 printf '\nWireGuard Endpoint diagnostics (not a handshake success check):\n'
 if [[ -s "$CONFIG_FILE" ]] && command -v jq >/dev/null 2>&1; then
   jq -r '.endpoints[]? | select(.tag=="wg-endpoint") | "  Endpoint: " + .tag + "\n  Peer: " + ((.peers[0].address // "<unset>")|tostring) + ":" + ((.peers[0].port // 0)|tostring) + "\n  Resolver strategy: " + (.domain_resolver.strategy // "not configured")' "$CONFIG_FILE" || true
   if jq -e '.endpoints[]? | select(.tag=="wg-endpoint" and ((.system // false) == false))' "$CONFIG_FILE" >/dev/null 2>&1; then
     printf '  Peer handshake telemetry: unavailable (system=false userspace Endpoint; this manager has no supported per-peer handshake query).\n'
     printf '  Log interpretation: recent handshake lines are event/error evidence only; no matching error does not prove a successful handshake.\n'
   elif jq -e '.endpoints[]? | select(.tag=="wg-endpoint" and (.system == true))' "$CONFIG_FILE" >/dev/null 2>&1; then
     printf '  Peer handshake telemetry: system Endpoint configured; this manager does not currently collect kernel wg latest-handshake data.\n'
   fi
 else
   echo "  Endpoint config unavailable."
 fi
 if [[ -s "$STATE_DIR/egress-owned.tsv" ]]; then
   while IFS='|' read -r family mark table prio gw dev addr role; do
     [[ "$role" == dynamic ]] || continue
     mark_hex=$(printf '0x%x' "$mark")
     printf '  IPv%s Endpoint policy (mark=%s table=%s priority=%s):\n' "$family" "$mark" "$table" "$prio"
     ip -"$family" rule show | grep -E "fwmark ($mark|$mark_hex)(/|[[:space:]])" || echo "    policy rule missing"
     ip -"$family" route show table "$table" || echo "    route table unavailable"
     probe_record=""
     if [[ -s "$PROBE_STATE_FILE" ]]; then
       probe_record=$(awk -F'|' -v f="$family" -v m="$mark" '$1==f && $2==m {print $3 "|" $4 "|" $5 "|" ($6=="true" ? "locked" : "unlocked"); exit}' "$PROBE_STATE_FILE")
     fi
     if [[ -z "$probe_record" ]]; then
       printf '    IPv%s physical egress probe: no result recorded yet\n' "$family"
     else
       IFS='|' read -r probe_count probe_result probe_time probe_lock <<<"$probe_record"
       printf '    IPv%s physical egress probe: %s (consecutive failures=%s, last check=%s, fail-closed=%s)\n' "$family" "$probe_result" "$probe_count" "$probe_time" "$probe_lock"
     fi
   done <"$STATE_DIR/egress-owned.tsv"
 else
   echo "  Dynamic Endpoint ownership state unavailable."
 fi
 if command -v journalctl >/dev/null 2>&1; then
   local recent_logs
   recent_logs=$(journalctl -u singbox-H.service -n 200 --no-pager 2>/dev/null || true)
   printf '  Recent log classification (last 200 service lines; not a handshake verdict):\n'
   print_wireguard_log_category 'DNS/Endpoint resolution' 'lookup|resolve|no such host|temporary failure in name resolution|dns.*(fail|error)' "$recent_logs"
   print_wireguard_log_category 'Endpoint/peer availability' 'no known endpoint|endpoint.*(unset|missing|unavailable)' "$recent_logs"
   print_wireguard_log_category 'Physical route/socket send' 'network is unreachable|no route|failed to send|sendmsg|udp.*(error|failed)' "$recent_logs"
   print_wireguard_log_category 'Handshake retry/failure events' 'handshake.*(failed|timeout|timed out|did not complete|retry)' "$recent_logs"
   printf '  Recent WireGuard/network log events (last 40 matching lines):\n'
   grep -Ei 'wireguard|handshake|endpoint|network is unreachable|no route|failed to send|sendmsg|udp' <<<"$recent_logs" | tail -n 40 || true
 fi
}
status(){
 "$BIN" version 2>/dev/null || true
 systemctl --no-pager --full status singbox-H.service || true
 systemctl --no-pager --full status singbox-H-egress.service || true
 diagnose_wireguard
}
uninstall(){
 read -r -p "输入 YES 确认仅删除 singbox-H 管理的文件和服务：" answer
 [[ "$answer" == YES ]] || return 1
 acquire_apply_lock || die "Cannot uninstall while another singbox-H configuration transaction is running."
 # Keep apply.lock and its parent directory: unlinking a locked inode would let
 # another process create a new lock file and bypass this exclusion.
 # Stop all workers before touching owned routes. Preserve the ownership ledger
 # and cleanup runtime if cleanup cannot be completed; never erase the only
 # record of routes that may still exist in the kernel.
 systemctl stop singbox-H-egress.timer 2>/dev/null || true
 systemctl stop singbox-H-egress.service 2>/dev/null || true
 systemctl stop singbox-H.service 2>/dev/null || true
 if [[ -x "$EGRESS_SCRIPT" ]]; then
   "$EGRESS_SCRIPT" cleanup || die "Egress cleanup failed; preserving the cleanup runtime and ownership ledger for recovery."
 elif [[ -f "$STATE_DIR/egress-owned.tsv" ]]; then
   die "Owned egress ledger exists but cleanup runtime is missing; refusing to delete ownership state."
 fi
 systemctl disable singbox-H.service 2>/dev/null || true
 systemctl disable singbox-H-egress.timer 2>/dev/null || true
 systemctl disable singbox-H-egress.service 2>/dev/null || true
 rm -f "$SERVICE" "$EGRESS_SERVICE" "$EGRESS_TIMER" "$EGRESS_SCRIPT" "$EGRESS_SCRIPT.new" "$BIN"
 rm -rf "$CONFIG_DIR" "$LOG_DIR"
 if [[ -d "$STATE_DIR" ]]; then
   find "$STATE_DIR" -mindepth 1 -maxdepth 1 ! -name apply.lock -exec rm -rf -- {} +
 fi
 systemctl daemon-reload
 release_apply_lock
 log INFO "singbox-H removed; Mihomo files/services were not touched."
}
# Services v2 preview remains side-effect-free; formal multi-service apply uses the B5 transactional path below.
# Allocate all service routing tuples with one allocator invocation; this is read-only.
allocate_services_v2_resources(){
 local input="$1" count has4 has6 families marks_json tables_json priorities_json
 count=$(jq -er '.services | length' "$input") || die "Unable to count services v2 entries."
 has4=$(jq -r '[.services[].egress.ipv4_addresses[]?] | length > 0' "$input")
 has6=$(jq -r '[.services[].egress.ipv6_addresses[]?] | length > 0' "$input")
 families=""
 [[ "$has4" != true ]] || families=4
 [[ "$has6" != true ]] || families="${families:+$families,}6"
 [[ -n "$families" ]] || die "Services v2 has no allocatable egress address family."
 allocate_proxy_resources "$count" "$families"
 marks_json=$(printf '%s\n' "${RESOURCE_MARKS[@]}" | jq -Rsc 'split("\n") | map(select(length > 0) | tonumber)')
 tables_json=$(printf '%s\n' "${RESOURCE_TABLES[@]}" | jq -Rsc 'split("\n") | map(select(length > 0) | tonumber)')
 priorities_json=$(printf '%s\n' "${RESOURCE_PRIORITIES[@]}" | jq -Rsc 'split("\n") | map(select(length > 0) | tonumber)')
 [[ $(jq 'length' <<<"$marks_json") -eq "$count" && $(jq 'length' <<<"$tables_json") -eq "$count" && $(jq 'length' <<<"$priorities_json") -eq "$count" ]] || die "Allocator returned an incomplete services v2 resource set."
 for ((i=0;i<count;i++)); do log INFO "services-v2[$i] resource mark=${RESOURCE_MARKS[$i]} table=${RESOURCE_TABLES[$i]} priority=${RESOURCE_PRIORITIES[$i]}" >&2; done
 SERVICES_V2_MARKS_JSON="$marks_json"; SERVICES_V2_TABLES_JSON="$tables_json"; SERVICES_V2_PRIORITIES_JSON="$priorities_json"
}
prepare_services_v2_egress(){
 local input="$1" count i mode sid addr4 addr6 need4 need6 dev4="" gw4="" dev6="" gw6="" mark table prio
 local -a resolved4=() resolved6=()
 count=$(jq -er '.services | length' "$input") || die "Unable to count services v2 entries."
 need4=$(jq -r '[.services[].egress.ipv4_addresses[]?] | length > 0' "$input")
 need6=$(jq -r '[.services[].egress.ipv6_addresses[]?] | length > 0' "$input")
 if [[ "$need4" == true ]]; then detect_default 4 || die "IPv4 default route is unavailable for services v2 egress."; dev4="$DEFAULT_DEV"; gw4="$DEFAULT_GW"; fi
 if [[ "$need6" == true ]]; then detect_default 6 || die "IPv6 default route is unavailable for services v2 egress."; dev6="$DEFAULT_DEV"; gw6="$DEFAULT_GW"; fi
 EGRESS_OWNED_ENTRIES=()
 for ((i=0;i<count;i++)); do
   sid=$(jq -er --argjson i "$i" '.services[$i].id' "$input")
   mode=$(jq -er --argjson i "$i" '.services[$i].egress.mode' "$input")
   addr4=$(jq -r --argjson i "$i" '.services[$i].egress.ipv4_addresses[0] // ""' "$input")
   addr6=$(jq -r --argjson i "$i" '.services[$i].egress.ipv6_addresses[0] // ""' "$input")
   mark="${RESOURCE_MARKS[$i]}"; table="${RESOURCE_TABLES[$i]}"; prio="${RESOURCE_PRIORITIES[$i]}"
   resolved4=(); resolved6=()
   if [[ -n "$addr4" ]]; then
     collect_addresses 4 "$addr4" "$dev4" resolved4 || die "Service index $i IPv4 source address is not assigned to the physical egress interface."
     ((${#resolved4[@]} == 1)) || die "Service index $i must resolve to exactly one IPv4 source address."
     EGRESS_OWNED_ENTRIES+=("4|$mark|$table|$prio|$gw4|$dev4|${resolved4[0]}|service:$sid")
   fi
   if [[ -n "$addr6" ]]; then
     collect_addresses 6 "$addr6" "$dev6" resolved6 || die "Service index $i IPv6 source address is not assigned to the physical egress interface."
     ((${#resolved6[@]} == 1)) || die "Service index $i must resolve to exactly one IPv6 source address."
     EGRESS_OWNED_ENTRIES+=("6|$mark|$table|$prio|$gw6|$dev6|${resolved6[0]}|service:$sid")
   fi
   [[ "$mode" == auto && ( -n "$addr4" || -n "$addr6" ) || "$mode" != auto ]] || die "Service index $i auto egress has no source address."
 done
 PORT_COUNT="$count"
 EGRESS_PREBUILT_OWNED=true
 EGRESS_MODE=dual
 INBOUND_TYPE=""; OUTBOUND_TYPE=""
 prepare_egress
}
build_services_v2_config(){
 local input="$1" output="$2" marks_json="$3" tables_json="$4" priorities_json="$5"
 python3 - "$SCRIPT_DIR" "$input" "$output" "$marks_json" "$tables_json" "$priorities_json" <<'PY'
import importlib.util, json, sys
from pathlib import Path
root, source, destination = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
marks, tables, priorities = (json.loads(value) for value in sys.argv[4:7])
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load " + name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
model_module = load("singbox_h_v2_model", root / "scripts/singbox-H-config-model.py")
renderer = load("singbox_h_v2_renderer", root / "scripts/singbox-H-config-renderer.py")
data = json.loads(source.read_text(encoding="utf-8"))
if not (len(marks) == len(tables) == len(priorities) == len(data["services"])):
    raise ValueError("allocator resource count does not match services count")
if len(set(marks)) != len(marks) or len(set(tables)) != len(tables) or len(set(priorities)) != len(priorities):
    raise ValueError("allocator returned duplicate routing resources")
inbounds, outbounds, rules, endpoints = [], [], [], []
for index, service in enumerate(data["services"]):
    egress = service["egress"]
    inbound = service["inbound"]
    v1 = {
        "model_version": 1,
        "inbound": {
            "protocol": inbound["protocol"], "listen_address": inbound["listen_address"],
            "start_port": inbound["listen_port"], "port_count": 1, "options": inbound["options"],
        },
        "outbound": service["outbound"],
        "egress": egress,
    }
    if "public_ipv4" in data:
        v1["public_ipv4"] = data["public_ipv4"]
    normalized = model_module.validate_model(v1)
    fragments = renderer.render_protocol_objects(normalized)
    sid = service["id"]
    mark = marks[index]
    for item in fragments["inbounds"]:
        item["tag"] = f"in-{sid}"
        inbounds.append(item)
    if fragments["wireguard_endpoint"]:
        raise ValueError("WireGuard endpoints are not supported in services v2")
    outbound = dict(fragments["outbound_template"])
    outbound["tag"] = f"out-{sid}"
    outbound["routing_mark"] = mark
    if egress["ipv4_addresses"]:
        outbound["inet4_bind_address"] = egress["ipv4_addresses"][index % len(egress["ipv4_addresses"])]
    if egress["ipv6_addresses"]:
        outbound["inet6_bind_address"] = egress["ipv6_addresses"][index % len(egress["ipv6_addresses"])]
    outbounds.append(outbound)
    if egress["mode"] == "ipv4":
        rules.append({"inbound": [f"in-{sid}"], "ip_version": 6, "action": "reject"})
    elif egress["mode"] == "ipv6":
        rules.append({"inbound": [f"in-{sid}"], "ip_version": 4, "action": "reject"})
    rules.append({"inbound": [f"in-{sid}"], "action": "route", "outbound": f"out-{sid}"})
config = {
    "log": {"level": "info", "timestamp": True},
    "inbounds": inbounds,
    "endpoints": endpoints,
    "outbounds": outbounds + [{"type": "block", "tag": "block"}],
    "route": {"rules": rules, "final": "block", "auto_detect_interface": False},
}
destination.write_text(json.dumps(config, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
PY
}

# Services v2 validation is shared by preview and the transactional multi-listener apply path.
validate_services_v2_json(){
 local input="$1" tmpdir model_file
 local -a model_files=()
 tmpdir=$(mktemp -d) || return 2
 chmod 0700 "$tmpdir"
 if ! python3 - "$input" "$tmpdir" <<'PY'
import json, re, sys
from pathlib import Path

source, target = Path(sys.argv[1]), Path(sys.argv[2])
inbound_protocols = {
    "socks", "http", "vmess", "shadowsocks", "vless",
    "trojan", "anytls", "hysteria2", "tuic",
}
outbound_protocols = {
    "direct", "socks", "http", "vmess", "shadowsocks", "vless",
    "trojan", "anytls", "hysteria2", "tuic",
}

def fail(message):
    print("invalid singbox-H services v2: " + message, file=sys.stderr)
    raise SystemExit(2)

def exact_object(value, required, name):
    if not isinstance(value, dict):
        fail(name + " must be an object")
    keys = set(value)
    unknown, missing = keys - required, required - keys
    if unknown:
        fail(name + " contains unsupported fields: " + ", ".join(sorted(unknown)))
    if missing:
        fail(name + " is missing required fields: " + ", ".join(sorted(missing)))
    return value

try:
    root = json.loads(source.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    fail(str(exc))

if not isinstance(root, dict):
    fail("root must be an object")
allowed_root = {"model_version", "services", "public_ipv4"}
if set(root) - allowed_root:
    fail("unsupported root fields: " + ", ".join(sorted(set(root) - allowed_root)))
if not isinstance(root.get("model_version"), int) or isinstance(root.get("model_version"), bool) or root.get("model_version") != 2:
    fail("model_version must equal 2")
services = root.get("services")
if not isinstance(services, list) or not 0 <= len(services) <= 100:
    fail("services must contain 0..100 service objects")

ids, ports = set(), set()
for index, raw in enumerate(services):
    label = "services[" + str(index) + "]"
    service = exact_object(raw, {"id", "inbound", "outbound", "egress"}, label)
    sid = service["id"]
    if not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", sid):
        fail(label + ".id must be 1..64 safe ASCII characters")
    if sid in ids:
        fail("duplicate service id: " + sid)
    ids.add(sid)

    inbound = exact_object(service["inbound"],
        {"protocol", "listen_address", "listen_port", "options"}, label + ".inbound")
    protocol = inbound["protocol"]
    if not isinstance(protocol, str) or protocol not in inbound_protocols:
        fail(label + ".inbound.protocol is not one of the nine supported proxy protocols")
    listen = inbound["listen_address"]
    if not isinstance(listen, str) or not listen:
        fail(label + ".inbound.listen_address must be a non-empty string")
    port = inbound["listen_port"]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        fail(label + ".inbound.listen_port must be an integer from 1 to 65535")
    if port in ports:
        fail("duplicate listener port: " + str(port))
    ports.add(port)
    if not isinstance(inbound["options"], dict):
        fail(label + ".inbound.options must be an object")

    outbound = exact_object(service["outbound"], {"protocol", "options"}, label + ".outbound")
    if not isinstance(outbound["protocol"], str) or outbound["protocol"] not in outbound_protocols:
        fail(label + ".outbound.protocol is unsupported")
    if not isinstance(outbound["options"], dict):
        fail(label + ".outbound.options must be an object")

    egress = exact_object(service["egress"],
        {"mode", "ipv4_addresses", "ipv6_addresses"}, label + ".egress")
    if not isinstance(egress["ipv4_addresses"], list) or not isinstance(egress["ipv6_addresses"], list):
        fail(label + ".egress address fields must be arrays")
    if len(egress["ipv4_addresses"]) > 1 or len(egress["ipv6_addresses"]) > 1:
        fail(label + ".egress supports at most one source address per family per service")
    mode = egress["mode"]
    if mode == "ipv4" and egress["ipv6_addresses"]:
        fail(label + ".egress ipv4 mode cannot include IPv6 source addresses")
    if mode == "ipv6" and egress["ipv4_addresses"]:
        fail(label + ".egress ipv6 mode cannot include IPv4 source addresses")
    if mode == "auto" and not (egress["ipv4_addresses"] or egress["ipv6_addresses"]):
        fail(label + ".egress auto mode requires at least one explicit source address")
    v1 = {
        "model_version": 1,
        "inbound": {
            "protocol": protocol,
            "listen_address": listen,
            "start_port": port,
            "port_count": 1,
            "options": inbound["options"],
        },
        "outbound": outbound,
        "egress": egress,
    }
    if "public_ipv4" in root:
        v1["public_ipv4"] = root["public_ipv4"]
    (target / (str(index).zfill(4) + ".json")).write_text(
        json.dumps(v1, ensure_ascii=False), encoding="utf-8"
    )
PY
 then
   rm -rf -- "$tmpdir"
   return 2
 fi
 shopt -s nullglob
 model_files=("$tmpdir"/*.json)
 shopt -u nullglob
 for model_file in "${model_files[@]}"; do
   python3 "$SCRIPT_DIR/scripts/singbox-H-config-model.py" "$model_file" >/dev/null || {
     rm -rf -- "$tmpdir"; return 2;
   }
   python3 "$SCRIPT_DIR/scripts/singbox-H-config-renderer.py" "$model_file" >/dev/null || {
     rm -rf -- "$tmpdir"; return 2;
   }
 done
 rm -rf -- "$tmpdir"
 log INFO "Services v2 structure, unique IDs/ports, nine-protocol allowlist, model options and renderer validation passed."
}

apply_services_v2_empty(){
 root
 need systemctl; need flock
 install_service
 begin_transaction
 backup_config
 systemctl stop singbox-H.service 2>/dev/null || true
 if [[ -x "$EGRESS_SCRIPT" ]]; then
   "$EGRESS_SCRIPT" cleanup || die "Unable to remove owned egress routes; restoring previous service state."
 elif [[ -f "$STATE_DIR/egress-owned.tsv" ]]; then
   die "Owned egress ledger exists but cleanup runtime is missing; refusing to discard routing ownership."
 fi
 systemctl stop singbox-H-egress.timer 2>/dev/null || true
 systemctl stop singbox-H-egress.service 2>/dev/null || true
 systemctl disable singbox-H-egress.timer 2>/dev/null || true
 systemctl disable singbox-H-egress.service 2>/dev/null || true
 systemctl disable singbox-H.service 2>/dev/null || true
 rm -f -- "$CONFIG_FILE" "$EGRESS_SCRIPT" "$EGRESS_SERVICE" "$EGRESS_TIMER" "$SERVICE"
 printf '{"model_version":2,"services":[]}\n' >"$STATE_DIR/services-v2.json.new"
 chmod 0600 "$STATE_DIR/services-v2.json.new"
 mv -f -- "$STATE_DIR/services-v2.json.new" "$STATE_DIR/services-v2.json"
 systemctl daemon-reload
 commit_transaction
 log INFO "All proxy services removed; singbox-H remains installed with an empty services-v2 manifest."
}
apply_services_v2(){
 local input="$1" candidate
 root
 need python3; need jq; need ip; need systemctl; need flock
 validate_services_v2_json "$input" >&2 || die "Services v2 validation failed; no host state was changed."
 if [[ "$(jq -r '.services | length' "$input")" == 0 ]]; then apply_services_v2_empty; return $?; fi
 install_service
 begin_transaction
 backup_config
 allocate_services_v2_resources "$input"
 prepare_services_v2_egress "$input"
 candidate="${CONFIG_FILE}.new"
 build_services_v2_config "$input" "$candidate" "$SERVICES_V2_MARKS_JSON" "$SERVICES_V2_TABLES_JSON" "$SERVICES_V2_PRIORITIES_JSON" || die "Unable to synthesize services v2 config; rolling back."
 chmod 0600 "$candidate"
 "$BIN" check -c "$candidate" || die "sing-box rejected services v2 config; rolling back."
 mv -f -- "$candidate" "$CONFIG_FILE"
 systemctl stop singbox-H.service 2>/dev/null || true
 mv -f -- "$EGRESS_SCRIPT.new" "$EGRESS_SCRIPT"
 systemctl enable singbox-H-egress.service
 systemctl restart singbox-H-egress.service
 : >"$TRANSACTION_DIR/egress-started"
 systemctl enable --now singbox-H-egress.timer
 write_service
 systemctl enable singbox-H.service
 systemctl restart singbox-H.service
 systemctl is-active --quiet singbox-H.service || die "sing-box service did not become active; rolling back all services and egress resources."
 install -m 0600 -- "$input" "$STATE_DIR/services-v2.json.new"
 mv -f -- "$STATE_DIR/services-v2.json.new" "$STATE_DIR/services-v2.json"
 commit_transaction
 log INFO "services v2 applied atomically: $PORT_COUNT services; config=$CONFIG_FILE"
}
manage_socks5_v2(){
 local action="$1"; shift
 python3 - "$SCRIPT_DIR" "$action" "$@" <<'PY'
import importlib.util, ipaddress, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
root, action, args = Path(sys.argv[1]), sys.argv[2], sys.argv[3:]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load " + name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
provision = load("singbox_h_socks_provision", root / "scripts/singbox-H-socks-provision.py")
exporter = load("singbox_h_socks_exporter", root / "scripts/singbox-H-socks-client-export.py")
test_mode = os.environ.get("SINGBOX_H_TEST_MODE") == "1"
state_dir = Path(os.environ.get("SINGBOX_H_STATE_DIR", "/var/lib/singbox-H"))
config_file = Path(os.environ.get("SINGBOX_H_CONFIG_FILE", "/etc/singbox-H/config.json"))
defaults_default = Path(os.environ.get("SINGBOX_H_SOCKS_DEFAULTS", "/etc/singbox-H/socks-defaults.sh"))
export_default = Path(os.environ.get("SINGBOX_H_SOCKS_EXPORT_DIR", str(state_dir / "client-exports")))
if action == "provision":
    if len(args) < 2 or len(args) > 4: raise SystemExit("Usage: --socks-provision-v2 SERVICE_ID SERVER [DEFAULTS_FILE] [EXPORT_DIR]")
    service_id, server = args[0], exporter.valid_host(args[1])
    defaults_path = Path(args[2]) if len(args) > 2 and args[2] else defaults_default
    export_root = Path(args[3]) if len(args) > 3 and args[3] else export_default
elif action == "release":
    if len(args) < 1 or len(args) > 3: raise SystemExit("Usage: --socks-release-v2 SERVICE_ID [DEFAULTS_FILE] [EXPORT_DIR]")
    service_id = args[0]; defaults_path = Path(args[1]) if len(args) > 1 and args[1] else defaults_default
    export_root = Path(args[2]) if len(args) > 2 and args[2] else export_default
elif action == "export":
    if len(args) < 2 or len(args) > 4: raise SystemExit("Usage: --socks-export-v2 SERVICE_ID SERVER [DEFAULTS_FILE] [EXPORT_DIR]")
    service_id, server = args[0], exporter.valid_host(args[1])
    defaults_path = Path(args[2]) if len(args) > 2 and args[2] else defaults_default
    export_root = Path(args[3]) if len(args) > 3 and args[3] else export_default
elif action == "inventory":
    if len(args) > 1: raise SystemExit("Usage: --socks-inventory-v2 [DEFAULTS_FILE]")
    defaults_path = Path(args[0]) if args and args[0] else defaults_default
    export_root = export_default
else: raise SystemExit("unknown SOCKS5 v2 action")
if action != "inventory" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", service_id):
    raise SystemExit("service ID must be 1-128 safe ASCII characters")
defaults = provision.load_defaults(defaults_path, test_mode)
defaults["state_file"].parent.mkdir(mode=0o700, parents=True, exist_ok=True)
state_dir.mkdir(mode=0o700, parents=True, exist_ok=True); os.chmod(state_dir, 0o700)
manifest_path = state_dir / "services-v2.json"
def read_manifest():
    if manifest_path.is_file():
        value = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or value.get("model_version") != 2 or not isinstance(value.get("services"), list):
            raise ValueError("services-v2 manifest is corrupt or unsupported")
        return value
    if config_file.is_file():
        current = json.loads(config_file.read_text(encoding="utf-8"))
        if current.get("inbounds"):
            raise ValueError("active config has no services-v2 manifest; explicitly migrate the v1 model before managing SOCKS5 services")
    return {"model_version": 2, "services": []}
def default_egress():
    result = {}
    for version in (4, 6):
        route = subprocess.run(["ip", f"-{version}", "route", "show", "default"], text=True, capture_output=True)
        dev = ""
        for line in route.stdout.splitlines():
            fields = line.split()
            if fields and fields[0] == "default" and "dev" in fields:
                dev = fields[fields.index("dev") + 1]; break
        if not dev: continue
        listing = subprocess.run(["ip", "-o", f"-{version}", "addr", "show", "dev", dev], text=True, capture_output=True)
        keyword = "inet" if version == 4 else "inet6"
        for line in listing.stdout.splitlines():
            fields = line.split()
            if keyword not in fields: continue
            try: address = ipaddress.ip_interface(fields[fields.index(keyword) + 1]).ip
            except (ValueError, IndexError): continue
            if address.is_global:
                result["ipv4_addresses" if version == 4 else "ipv6_addresses"] = [str(address)]
                break
    v4 = result.get("ipv4_addresses", []); v6 = result.get("ipv6_addresses", [])
    if v4 and v6: mode = "dual"
    elif v4: mode = "ipv4"
    elif v6: mode = "ipv6"
    else: raise ValueError("no global source address found on a physical default route; configure an egress address before provisioning SOCKS5")
    return {"mode": mode, "ipv4_addresses": v4, "ipv6_addresses": v6}
def apply_manifest(value, lock_fd):
    fd, name = tempfile.mkstemp(prefix=".socks-v2-", suffix=".json", dir=state_dir)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2); stream.write("\n"); stream.flush(); os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        env = os.environ.copy()
        env.update({"SINGBOX_H_CONFIG_FILE": str(config_file), "SINGBOX_H_CONFIG_DIR": str(config_file.parent),
                    "SINGBOX_H_STATE_DIR": str(state_dir), "SINGBOX_H_APPLY_LOCK_FD": str(lock_fd)})
        return subprocess.run(["bash", str(root / "singbox-H.sh"), "--config-json", str(temporary)],
                              env=env, pass_fds=(lock_fd,)).returncode
    finally: temporary.unlink(missing_ok=True)
lock_fd = provision.open_apply_lock(state_dir)
allocation_created = False; keep_allocation = False
try:
    manifest = read_manifest()
    allocations = provision.ALLOCATOR._load(defaults["state_file"])["allocations"]
    if action == "inventory":
        rows = []
        for service in manifest["services"]:
            if service.get("inbound", {}).get("protocol") != "socks": continue
            port = service["inbound"].get("listen_port")
            rows.append({"id": service["id"], "protocol": "SOCKS5", "listen_address": service["inbound"].get("listen_address"),
                         "port": port, "egress": service.get("egress", {}), "port_registered": allocations.get(service["id"]) == port})
        print(json.dumps({"services": rows}, ensure_ascii=False, indent=2))
    elif action == "provision":
        existing = next((item for item in manifest["services"] if item.get("id") == service_id), None)
        if existing and existing.get("inbound", {}).get("protocol") != "socks":
            raise ValueError("service ID is already used by a non-SOCKS protocol")
        allocation_created = service_id not in allocations
        port = provision.ALLOCATOR.allocate(defaults["state_file"], service_id, defaults["start"], defaults["end"], defaults["listen"], lock_fd=lock_fd)
        if existing and existing["inbound"].get("listen_port") != port:
            raise ValueError("SOCKS5 port registry and services-v2 manifest disagree; refusing to change a live listener implicitly")
        if existing:
            service = existing
            service["inbound"]["listen_address"] = defaults["listen"]
            service["inbound"]["listen_port"] = port
            service["inbound"]["options"] = {"users": [{"username": defaults["username"], "password": defaults["password"]}]}
        else:
            service = {"id": service_id, "inbound": {"protocol": "socks", "listen_address": defaults["listen"],
                       "listen_port": port, "options": {"users": [{"username": defaults["username"], "password": defaults["password"]}]}},
                       "outbound": {"protocol": "direct", "options": {}}, "egress": default_egress()}
            manifest["services"].append(service)
        rc = apply_manifest(manifest, lock_fd)
        if rc: raise RuntimeError(f"singbox-H v2 apply failed with exit code {rc}")
        keep_allocation = True
        files = exporter.export(config_file, server, port, defaults["username"], defaults["password"], export_root / service_id)
        print(f"SOCKS5 service provisioned: id={service_id} port={port}")
        for path in files: print(path)
    elif action == "export":
        service = next((item for item in manifest["services"] if item.get("id") == service_id), None)
        if not service or service.get("inbound", {}).get("protocol") != "socks": raise ValueError("SOCKS5 service ID was not found")
        port = service["inbound"].get("listen_port")
        files = exporter.export(config_file, server, port, defaults["username"], defaults["password"], export_root / service_id)
        for path in files: print(path)
    elif action == "release":
        service = next((item for item in manifest["services"] if item.get("id") == service_id), None)
        if not service or service.get("inbound", {}).get("protocol") != "socks": raise ValueError("SOCKS5 service ID was not found")
        export_path = export_root / service_id
        if export_path.is_symlink(): raise ValueError("refusing to remove a symlinked client export directory")
        manifest["services"] = [item for item in manifest["services"] if item.get("id") != service_id]
        rc = apply_manifest(manifest, lock_fd)
        if rc: raise RuntimeError(f"singbox-H v2 apply failed with exit code {rc}; port allocation was retained")
        provision.ALLOCATOR.release(defaults["state_file"], service_id, lock_fd=lock_fd)
        if export_path.is_dir(): shutil.rmtree(export_path)
        print(f"SOCKS5 service released: id={service_id}")
finally:
    if allocation_created and not keep_allocation:
        provision.ALLOCATOR.release(defaults["state_file"], service_id, lock_fd=lock_fd)
    os.close(lock_fd)
PY
}
migrate_v1_json(){
 local input="$1" output="$2" service_id="$3"
 [[ "$input" != "$output" ]] || die "Migration input and output paths must be different."
 [[ ! -e "$output" && ! -L "$output" ]] || die "Migration output already exists; refusing to overwrite it."
 python3 - "$SCRIPT_DIR" "$input" "$output" "$service_id" <<'PY' || return $?
import importlib.util, json, os, re, sys, tempfile
from pathlib import Path
root, source, destination, base_id = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", base_id):
    raise SystemExit("migration service ID must be 1-64 safe ASCII characters")
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load " + name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
model = load("singbox_h_migration_model", root / "scripts/singbox-H-config-model.py")
renderer = load("singbox_h_migration_renderer", root / "scripts/singbox-H-config-renderer.py")
legacy = model.validate_model(json.loads(source.read_text(encoding="utf-8")))
inbound = legacy["inbound"]
if inbound["protocol"] == "wireguard":
    raise SystemExit("WireGuard v1 models cannot be migrated into proxy services v2; keep WireGuard as the optional compatibility module")
if len(legacy["egress"]["ipv4_addresses"]) > 1 or len(legacy["egress"]["ipv6_addresses"]) > 1:
    raise SystemExit("v1 model has multiple egress addresses in one family; reduce to one source address per family before migration")
if legacy["egress"]["mode"] == "auto" and not (legacy["egress"]["ipv4_addresses"] or legacy["egress"]["ipv6_addresses"]):
    raise SystemExit("v1 auto egress has no explicit source address; add an IPv4 or IPv6 source address before migration")
services = []
for offset in range(inbound["port_count"]):
    port = inbound["start_port"] + offset
    sid = base_id if inbound["port_count"] == 1 else f"{base_id}-{port}"
    if len(sid) > 64:
        raise SystemExit("generated service ID exceeds 64 characters; choose a shorter base ID")
    service = {
        "id": sid,
        "inbound": {"protocol": inbound["protocol"], "listen_address": inbound["listen_address"],
                    "listen_port": port, "options": inbound["options"]},
        "outbound": legacy["outbound"],
        "egress": legacy["egress"],
    }
    renderer.render_protocol_objects({
        "model_version": 1,
        "inbound": {"protocol": service["inbound"]["protocol"],
                    "listen_address": service["inbound"]["listen_address"],
                    "start_port": port, "port_count": 1, "options": service["inbound"]["options"]},
        "outbound": service["outbound"], "egress": service["egress"],
    })
    services.append(service)
result = {"model_version": 2, "services": services}
if "public_ipv4" in legacy:
    result["public_ipv4"] = legacy["public_ipv4"]
destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
fd, temporary = tempfile.mkstemp(prefix=f".{destination.name}.migration-", dir=destination.parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("migration output appeared during generation; refusing overwrite")
    os.link(temporary, destination)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
print(f"Migrated {len(services)} proxy service(s) to {destination}; original v1 file was not modified.")
PY
 if ! validate_services_v2_json "$output" >&2; then rm -f -- "$output"; die "Migrated model failed services v2 validation; output was removed and original v1 file was preserved."; fi
 log INFO "v1-to-v2 migration preview created; review $output before applying it."
}
main(){
 if [[ "${1:-}" == --help || "${1:-}" == help ]]; then usage; return 0; fi
 if [[ "${1:-}" == --socks-provision-v2 ]]; then
   [[ $# -ge 3 && $# -le 5 ]] || die "Usage: $0 --socks-provision-v2 SERVICE_ID SERVER [DEFAULTS_FILE] [EXPORT_DIR]"
   manage_socks5_v2 provision "$2" "$3" "${4:-}" "${5:-}"
   return $?
 fi
 if [[ "${1:-}" == --socks-release-v2 ]]; then
   [[ $# -ge 2 && $# -le 4 ]] || die "Usage: $0 --socks-release-v2 SERVICE_ID [DEFAULTS_FILE] [EXPORT_DIR]"
   manage_socks5_v2 release "$2" "${3:-}" "${4:-}"
   return $?
 fi
 if [[ "${1:-}" == --socks-export-v2 ]]; then
   [[ $# -ge 3 && $# -le 5 ]] || die "Usage: $0 --socks-export-v2 SERVICE_ID SERVER [DEFAULTS_FILE] [EXPORT_DIR]"
   manage_socks5_v2 export "$2" "$3" "${4:-}" "${5:-}"
   return $?
 fi
 if [[ "${1:-}" == --socks-inventory-v2 ]]; then
   [[ $# -le 2 ]] || die "Usage: $0 --socks-inventory-v2 [DEFAULTS_FILE]"
   manage_socks5_v2 inventory "${2:-}"
   return $?
 fi
 if [[ "${1:-}" == --migrate-v1-json ]]; then
   [[ $# -eq 4 && -f "$2" ]] || die "Usage: $0 --migrate-v1-json V1_FILE OUTPUT_V2_FILE SERVICE_ID"
   need python3; need jq
   migrate_v1_json "$2" "$3" "$4"
   return $?
 fi
 if [[ "${1:-}" == --validate-json ]]; then
   [[ $# -eq 2 && -f "$2" ]] || die "Usage: $0 --validate-json FILE"
   need python3; need jq
   if jq -e '.model_version == 2' "$2" >/dev/null 2>&1; then
     validate_services_v2_json "$2"
     return $?
   fi
   local normalized_model
   normalized_model=$(python3 "$SCRIPT_DIR/scripts/singbox-H-config-model.py" "$2") || return 2
   local wg_mark
   wg_mark=$((MARK_BASE + $(jq -r '.inbound.port_count' <<<"$normalized_model")))
   python3 "$SCRIPT_DIR/scripts/singbox-H-config-renderer.py" "$2" --wireguard-routing-mark "$wg_mark" >/dev/null || return 2
   log INFO "JSON model and Python protocol rendering validation passed."
   return 0
 fi
 # v2 is intentionally blocked from the legacy v1 preview/apply pipeline.
 if [[ "${1:-}" == --preview-json ]]; then
   [[ $# -ge 2 && $# -le 3 && -f "$2" ]] || die "Usage: $0 --preview-json FILE [SING_BOX_BINARY]"
   need python3; need jq
   BIN="${3:-$BIN}"
   [[ -x "$BIN" ]] || die "Preview requires an executable sing-box binary; pass it as the third argument."
   PREVIEW_DIR=$(mktemp -d); chmod 0700 "$PREVIEW_DIR"
   if jq -e '.model_version == 2' "$2" >/dev/null 2>&1; then
     trap 'rm -rf -- "$PREVIEW_DIR"' EXIT
     need python3; need jq
     validate_services_v2_json "$2" >&2 || return 2
     [[ "$(jq -r '.services | length' "$2")" -gt 0 ]] || die "Services v2 preview requires at least one proxy service."
     STATE_DIR="$PREVIEW_DIR/state"; mkdir -p "$STATE_DIR"
     RT_TABLES_FILE="${SINGBOX_H_RT_TABLES_FILE:-/etc/iproute2/rt_tables}"
     allocate_services_v2_resources "$2"
     CONFIG_FILE="$PREVIEW_DIR/config.json"
     build_services_v2_config "$2" "$CONFIG_FILE" "$SERVICES_V2_MARKS_JSON" "$SERVICES_V2_TABLES_JSON" "$SERVICES_V2_PRIORITIES_JSON" || die "Services v2 config synthesis failed; no host state was changed."
     "$BIN" check -c "$CONFIG_FILE" || die "sing-box rejected the synthesized services v2 config; no host state was changed."
     cat "$CONFIG_FILE"
     return 0
   fi
   local normalized_model preview_dir CONFIG_MODEL_FILE="$2"
   normalized_model=$(python3 "$SCRIPT_DIR/scripts/singbox-H-config-model.py" "$2") || return 2
   trap 'rm -rf -- "$PREVIEW_DIR"' EXIT
   CONFIG_DIR="$PREVIEW_DIR/etc"; CONFIG_FILE="$CONFIG_DIR/config.json"
   SERVICE="$PREVIEW_DIR/systemd/singbox-H.service"
   EGRESS_SCRIPT="$PREVIEW_DIR/libexec/singbox-H-egress"
   EGRESS_SERVICE="$PREVIEW_DIR/systemd/singbox-H-egress.service"
   EGRESS_TIMER="$PREVIEW_DIR/systemd/singbox-H-egress.timer"
   STATE_DIR="$PREVIEW_DIR/state"; PROBE_STATE_FILE="$STATE_DIR/egress-probe-state.tsv"
   LOG_DIR="$PREVIEW_DIR/log"; PREVIEW_MODE=true
   LISTEN_ADDRESS=$(jq -r '.inbound.listen_address' <<<"$normalized_model")
   EGRESS_MODE=$(jq -r '.egress.mode' <<<"$normalized_model")
   EGRESS_IPV4=$(jq -r '.egress.ipv4_addresses | join(",")' <<<"$normalized_model")
   EGRESS_IPV6=$(jq -r '.egress.ipv6_addresses | join(",")' <<<"$normalized_model")
   PUBLIC_IPV4=$(jq -r '.public_ipv4 // ""' <<<"$normalized_model")
   export LISTEN_ADDRESS EGRESS_MODE EGRESS_IPV4 EGRESS_IPV6 PUBLIC_IPV4
   main --model-json < <(printf '%s' "$normalized_model")
   return
 fi
 if [[ "${1:-}" == --config-json ]]; then
   [[ $# -eq 2 && -f "$2" ]] || die "Usage: $0 --config-json FILE"
   need jq
   if jq -e '.model_version == 2' "$2" >/dev/null 2>&1; then
     apply_services_v2 "$2"
      return $?
   fi
   root
   [[ ! -f "$STATE_DIR/services-v2.json" ]] || die "A services-v2 manifest is active; refusing an implicit downgrade to v1. Use a reviewed v2 model or uninstall before switching formats."
   need python3
   local normalized_model CONFIG_MODEL_FILE="$2"
   normalized_model=$(python3 "$SCRIPT_DIR/scripts/singbox-H-config-model.py" "$2") || die "JSON configuration validation failed; no system changes were made."
   LISTEN_ADDRESS=$(jq -r '.inbound.listen_address' <<<"$normalized_model")
   EGRESS_MODE=$(jq -r '.egress.mode' <<<"$normalized_model")
   EGRESS_IPV4=$(jq -r '.egress.ipv4_addresses | join(",")' <<<"$normalized_model")
   EGRESS_IPV6=$(jq -r '.egress.ipv6_addresses | join(",")' <<<"$normalized_model")
   PUBLIC_IPV4=$(jq -r '.public_ipv4 // ""' <<<"$normalized_model")
   export LISTEN_ADDRESS EGRESS_MODE EGRESS_IPV4 EGRESS_IPV6 PUBLIC_IPV4
   main --model-json < <(printf '%s' "$normalized_model")
   return $?
 fi
 case "${1:-}" in
   --version) echo "$VERSION"; return;;
 esac
 if [[ "${PREVIEW_MODE:-false}" != true ]]; then root; fi
 case "${1:-}" in
   --version) echo "$VERSION"; return;;
   status) status; return;;
   uninstall) uninstall; return;;
   upgrade) [[ $# -le 2 ]] || die "Usage: $0 upgrade [VERSION]"; upgrade_singbox "${2:-$SINGBOX_DEFAULT_VERSION}"; return;;
 esac
 local JSON_MODEL_MODE=false
 if [[ "${1:-}" == --model-json ]]; then
   local model_payload
   model_payload=$(cat) || die "Unable to read normalized JSON model."
   INBOUND_TYPE=$(jq -r '.inbound.protocol' <<<"$model_payload")
   START_PORT=$(jq -r '.inbound.start_port' <<<"$model_payload")
   PORT_COUNT=$(jq -r '.inbound.port_count' <<<"$model_payload")
   OUTBOUND_TYPE=$(jq -r '.outbound.protocol' <<<"$model_payload")
   LISTEN_ADDRESS=$(jq -r '.inbound.listen_address' <<<"$model_payload")
   EGRESS_MODE=$(jq -r '.egress.mode' <<<"$model_payload")
   EGRESS_IPV4=$(jq -r '.egress.ipv4_addresses | join(",")' <<<"$model_payload")
   EGRESS_IPV6=$(jq -r '.egress.ipv6_addresses | join(",")' <<<"$model_payload")
   PUBLIC_IPV4=$(jq -r '.public_ipv4 // ""' <<<"$model_payload")
   JSON_MODEL_MODE=true
 fi
 validate_mode
 if [[ "${PREVIEW_MODE:-false}" != true ]]; then
   install_service
   if [[ "${1:-}" == install ]]; then log INFO "sing-box 已安装。请重新运行脚本进入配置向导。"; return; fi
 fi
 if [[ "$JSON_MODEL_MODE" != true ]]; then
   read -r -p "入站协议（socks/http/vmess/vless/shadowsocks/trojan/hysteria2/tuic/anytls/wireguard）：" INBOUND_TYPE
 fi
 case "$INBOUND_TYPE" in socks|http|vmess|vless|shadowsocks|trojan|hysteria2|tuic|anytls|wireguard) ;; *) die "不支持该入站协议。"; esac
 if [[ "$JSON_MODEL_MODE" != true ]]; then
   read -r -p "起始监听端口（1–65535）：" START_PORT
 fi
 valid_port "$START_PORT" || die "端口无效，请输入 1–65535 之间的数字。"
 START_PORT=$((10#$START_PORT))
 if [[ "$JSON_MODEL_MODE" != true ]]; then
   read -r -p "连续端口数量 [默认 1，最多 100]：" PORT_COUNT
   PORT_COUNT="${PORT_COUNT:-1}"
 fi
 [[ "$PORT_COUNT" =~ ^[0-9]+$ ]] || die "端口数量必须是数字。"
 PORT_COUNT=$((10#$PORT_COUNT))
 ((PORT_COUNT>=1 && PORT_COUNT<=100)) || die "端口数量必须在 1 到 100 之间。"
 ((START_PORT + PORT_COUNT - 1 <= 65535)) || die "端口范围超出 65535。"
 if [[ "$JSON_MODEL_MODE" != true ]]; then
   read -r -p "出站协议（direct/socks/http/shadowsocks/vmess/vless/trojan/hysteria2/tuic/anytls/wireguard）[默认 direct]：" OUTBOUND_TYPE
 fi
 OUTBOUND_TYPE="${OUTBOUND_TYPE:-direct}"
 case "$OUTBOUND_TYPE" in direct|socks|http|shadowsocks|vmess|vless|trojan|hysteria2|tuic|anytls|wireguard) ;; *) die "不支持该出站协议。";; esac
 if [[ "$INBOUND_TYPE" == wireguard && "$OUTBOUND_TYPE" == wireguard ]]; then
   die "当前不支持同时将 WireGuard 设为入站和出站：单个 Endpoint 无法安全承担两个独立隧道角色。"
 fi
 if [[ "$INBOUND_TYPE" == wireguard && "$PORT_COUNT" -ne 1 ]]; then
   die "WireGuard 入站仅提供一个 UDP 监听端口，请将端口数量设为 1。"
 fi
 if [[ "${PREVIEW_MODE:-false}" != true ]] && command -v ss >/dev/null 2>&1; then
   for ((i=0;i<PORT_COUNT;i++)); do
     if ss -H -lntu 2>/dev/null | awk -v p="$((START_PORT+i))" '$5 ~ (":" p "$") {found=1} END{exit !found}'; then die "端口 $((START_PORT+i)) 已被占用。"; fi
   done
 fi
 if [[ "$JSON_MODEL_MODE" != true ]]; then
   read -r -p "客户端连接使用的公网 IPv4（留空自动检测）：" PUBLIC_IPV4
 fi
 if [[ -z "$PUBLIC_IPV4" && "${PREVIEW_MODE:-false}" != true ]]; then PUBLIC_IPV4=$(detect_public || true); fi
 [[ -z "$PUBLIC_IPV4" ]] || valid_ipv4 "$PUBLIC_IPV4" || die "公网 IPv4 地址格式无效。"
 local active_config="$CONFIG_FILE"
 local temp_config="${active_config}.new"
 if [[ "${PREVIEW_MODE:-false}" == true ]]; then
   mkdir -p "$CONFIG_DIR"
   DEV4=preview0; DEV6=preview0
   EGRESS_WANT4=false; EGRESS_WANT6=false
   case "$EGRESS_MODE" in
     ipv4) EGRESS_WANT4=true;;
     ipv6) EGRESS_WANT6=true;;
     dual) EGRESS_WANT4=true; EGRESS_WANT6=true;;
     auto) [[ -z "$EGRESS_IPV4" ]] || EGRESS_WANT4=true; [[ -z "$EGRESS_IPV6" ]] || EGRESS_WANT6=true;;
   esac
   [[ "$EGRESS_WANT4" == true && -n "$EGRESS_IPV4" || "$EGRESS_WANT6" == true && -n "$EGRESS_IPV6" ]] || die "Preview requires explicit addresses for the selected egress mode."
 else
   begin_transaction
    if [[ "${SINGBOX_H_REQUIRE_EMPTY_CONFIG:-0}" == 1 && -s "$CONFIG_FILE" ]]; then
      jq -e 'type == "object" and ((.inbounds // []) == []) and ((keys - ["inbounds"]) | length == 0)' "$CONFIG_FILE" >/dev/null || die "Refusing to replace a non-empty active config during managed SOCKS5 bootstrap."
    fi
   backup_config
   prepare_egress
   detect_default 4 && DEV4="$DEFAULT_DEV" || DEV4=""
   detect_default 6 && DEV6="$DEFAULT_DEV" || DEV6=""
 fi
 # Keep the active config untouched until sing-box check validates the candidate.
 # Generate the candidate separately, then atomically replace live config.
 CONFIG_FILE="$temp_config"
 create_config
 CONFIG_FILE="$active_config"
 mv -f -- "$temp_config" "$active_config"
 chmod 0600 "$CONFIG_FILE"
 if [[ "${PREVIEW_MODE:-false}" == true ]]; then cat "$CONFIG_FILE"; return 0; fi
 systemctl stop singbox-H.service 2>/dev/null || true
 mv -f "$EGRESS_SCRIPT.new" "$EGRESS_SCRIPT"
 systemctl enable singbox-H-egress.service
 systemctl restart singbox-H-egress.service
 : >"$TRANSACTION_DIR/egress-started"
 systemctl enable --now singbox-H-egress.timer
 write_service
 systemctl enable singbox-H.service
 systemctl restart singbox-H.service
 systemctl is-active --quiet singbox-H.service || die "sing-box failed to start; inspect journalctl -u singbox-H."
 commit_transaction
 log INFO "sing-box 服务已启动。配置文件：$CONFIG_FILE"
 log INFO "入站协议：$INBOUND_TYPE；出站协议：$OUTBOUND_TYPE。"
 log INFO "客户端 IPv4 连接地址：${PUBLIC_IPV4:-未检测到}；端口范围：$START_PORT-$((START_PORT+PORT_COUNT-1))。"
 log INFO "出站模式：$EGRESS_MODE；每个监听端口使用独立的 mark/路由表。"
}
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
