#!/usr/bin/env bash
set -euo pipefail

SCRIPT="${1:-wireguard-subnet-SNAT-v8.1.sh}"
[ -f "$SCRIPT" ] || { echo "missing script: $SCRIPT" >&2; exit 1; }

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

bash -n "$SCRIPT"
grep -Fq 'readonly SCRIPT_VERSION="8.2.1"' "$SCRIPT" || fail "v8.1 compatibility entry point release version is not 8.2.1"

if grep -Eq '_add_dnat|_del_dnat|CHAIN_DNAT|DNAT --to-destination' "$SCRIPT"; then
    echo "inbound DNAT implementation must not exist" >&2
    exit 1
fi
if grep -Eq 'iptables .* (-A|-I) PREROUTING|iptables .* -j DNAT' "$SCRIPT"; then
    echo "new inbound DNAT/PREROUTING rules must not be created" >&2
    exit 1
fi

grep -Fq 'SNAT --to-source' "$SCRIPT"
grep -Fq -- '--ctstate INVALID -j DROP' "$SCRIPT"
grep -Fq -- '--ctstate NEW,ESTABLISHED,RELATED -j ACCEPT' "$SCRIPT"
grep -Fq -- '--ctstate ESTABLISHED,RELATED -j ACCEPT' "$SCRIPT"
grep -Fq 'route_mappings_' "$SCRIPT"
grep -Fq '_remove_legacy_dnat' "$SCRIPT"
grep -Fq 'save_rules || { err "保存防火墙规则或持久化失败"; return 1; }' "$SCRIPT" || fail "reconcile ignores firewall persistence failure"
grep -Fq 'WireGuard INPUT 端口规则恢复失败' "$SCRIPT" || fail "reconcile ignores INPUT rule failure"
grep -Fq 'Validate all persisted mappings before flushing' "$SCRIPT" || fail "reconcile flushes working chains before mapping preflight"
grep -Fq '[[ "$confirm" == "YES" ]]' "$SCRIPT" || fail "uninstall does not require uppercase YES"
grep -Fq 'rm -rf "$CONFIG_DIR"' "$SCRIPT" || fail "uninstall does not remove the complete WireGuard config tree"
grep -Fq 'rm -f "$IPTABLES_RULES" /etc/iptables/rules.v6 /etc/iptables/ip6tables.rules' "$SCRIPT" || fail "uninstall does not remove firewall persistence files"
grep -Fq 'NR==FNR { owned[$0]=1; next }' "$SCRIPT" || fail "uninstall does not preserve sysctl settings it did not add"
grep -Fq 'apt-get purge -y' "$SCRIPT" || fail "uninstall does not purge WireGuard/persistence packages"
if grep -Fq 'apt-get autoremove' "$SCRIPT"; then fail "uninstall must not autoremove shared dependencies"; fi
if grep -Eq 'iptables[[:space:]]+-F[[:space:]]+FORWARD|iptables[[:space:]]+-t[[:space:]]+nat[[:space:]]+-F[[:space:]]+POSTROUTING' "$SCRIPT"; then fail "uninstall flushes global firewall chains"; fi
grep -Fq 'iptables -t nat -D PREROUTING -j WG_DNAT' "$SCRIPT"

# Exercise the actual firewall helper functions with a stateful iptables mock.
HARNESS="$(
    {
        echo 'CHAIN_SNAT="WG_SNAT"'
        echo 'CHAIN_FORWARD="WG_FORWARD"'
        sed -n '/^_add_snat() {/,/^}/p' "$SCRIPT"
        sed -n '/^_del_snat() {/,/^}/p' "$SCRIPT"
        sed -n '/^_add_forward() {/,/^}/p' "$SCRIPT"
        sed -n '/^_del_forward() {/,/^}/p' "$SCRIPT"
    }
)"
debug() { :; }
eval "$HARNESS"

declare -a MOCK_RULES=()
MOCK_FAIL_RULE=""
iptables() {
    local -a args=("$@")
    local i action="" key
    for ((i=0; i<${#args[@]}; i++)); do
        case "${args[$i]}" in
            -C|-A|-D) action="${args[$i]}"; break ;;
        esac
    done
    [ -n "$action" ] || return 0
    local -a key_args=()
    key_args+=("${args[@]:0:i}")
    key_args+=("${args[@]:i+1}")
    key="${key_args[*]}"
    if [[ "$action" == "-A" && -n "$MOCK_FAIL_RULE" && "$key" == "$MOCK_FAIL_RULE" ]]; then
        return 1
    fi
    case "$action" in
        -C)
            for rule in "${MOCK_RULES[@]}"; do
                [ "$rule" = "$key" ] && return 0
            done
            return 1
            ;;
        -A)
            MOCK_RULES+=("$key")
            ;;
        -D)
            local -a updated=()
            local removed=false rule
            for rule in "${MOCK_RULES[@]}"; do
                if [ "$rule" = "$key" ] && [ "$removed" = false ]; then
                    removed=true
                    continue
                fi
                updated+=("$rule")
            done
            MOCK_RULES=("${updated[@]}")
            [ "$removed" = true ]
            ;;
    esac
}

_add_snat 192.168.88.2 198.51.100.10 eth0 || fail "first device SNAT add failed"
_add_snat 192.168.88.3 198.51.100.11 eth0 || fail "second device SNAT add failed"
[ "${#MOCK_RULES[@]}" -eq 2 ] || fail "per-device SNAT did not create exactly two rules"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq '192.168.88.2 -o eth0 -j SNAT --to-source 198.51.100.10' || fail "device 1 public IPv4 mapping incorrect"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq '192.168.88.3 -o eth0 -j SNAT --to-source 198.51.100.11' || fail "device 2 public IPv4 mapping incorrect"
_del_snat 192.168.88.2 198.51.100.10 eth0 || fail "device 1 SNAT delete failed"
[ "${#MOCK_RULES[@]}" -eq 1 ] || fail "deleting device 1 changed unrelated device rule"
[[ "${MOCK_RULES[0]}" == *"192.168.88.3"* ]] || fail "device 2 SNAT rule was not preserved"
pass "per-device SNAT mappings remain independent"

MOCK_RULES=()
_add_forward wg0 eth0 || fail "Conntrack forwarding rule setup failed"
[ "${#MOCK_RULES[@]}" -eq 4 ] || fail "expected INVALID drop, outbound, return, and inbound deny Conntrack rules"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'WG_FORWARD -m conntrack --ctstate INVALID -j DROP' || fail "INVALID state is not dropped"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'WG_FORWARD -i wg0 -o eth0 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT' || fail "outbound Conntrack rule incorrect"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'WG_FORWARD -i eth0 -o wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT' || fail "return path is not restricted to established/related"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'WG_FORWARD -i eth0 -o wg0 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP' || fail "new/untracked WAN-to-WireGuard traffic is not explicitly denied"
if printf '%s\n' "${MOCK_RULES[@]}" | grep -Eq -- '-i eth0 .*--ctstate (NEW|NEW,ESTABLISHED)'; then
    fail "WAN-initiated new inbound sessions are allowed"
fi
_del_forward wg0 eth0
[ "${#MOCK_RULES[@]}" -eq 1 ] || fail "interface forwarding cleanup removed global INVALID guard or left interface rules"
pass "Conntrack blocks unsolicited inbound sessions and cleans interface-specific rules"

# Failure injection: a failed return-path insertion must remove the temporary outbound rule.
MOCK_RULES=()
MOCK_FAIL_RULE='WG_FORWARD -i eth0 -o wg9 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
if _add_forward wg9 eth0; then
    fail "return-path insertion failure was reported as success"
fi
unset 'MOCK_FAIL_RULE'
[ "${#MOCK_RULES[@]}" -eq 1 ] || fail "failed setup left a partial outbound rule"
[[ "${MOCK_RULES[0]}" == 'WG_FORWARD -m conntrack --ctstate INVALID -j DROP' ]] || fail "failure cleanup removed or altered global INVALID guard"
pass "return-path failure removes partial per-interface forwarding state"

MOCK_RULES=()
MOCK_FAIL_RULE='WG_FORWARD -i eth0 -o wg8 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP'
if _add_forward wg8 eth0; then fail "inbound deny rule failure was reported as success"; fi
unset 'MOCK_FAIL_RULE'
[ "${#MOCK_RULES[@]}" -eq 1 ] || fail "failed inbound deny setup left partial interface rules"
[[ "${MOCK_RULES[0]}" == 'WG_FORWARD -m conntrack --ctstate INVALID -j DROP' ]] || fail "failed inbound deny setup altered the global invalid guard"
pass "inbound deny failure rolls back all partial interface rules"



# Public IPv4 pool validation: global-unicast only, unique, canonical dotted decimal.
POOL_HARNESS="$(
    {
        sed -n '/^validate_ip() {/,/^}/p' "$SCRIPT"
        sed -n '/^is_public_ipv4() {/,/^}/p' "$SCRIPT"
        sed -n '/^validate_public_ip_pool() {/,/^}/p' "$SCRIPT"
        sed -n '/^validate_reserved_public_ip() {/,/^}/p' "$SCRIPT"
        sed -n '/^validate_dns_servers() {/,/^}/p' "$SCRIPT"
    }
)"
err() { printf 'POOL ERROR: %s\n' "$*" >&2; }
eval "$POOL_HARNESS"
POOL_FILE=$(mktemp)
trap 'rm -f "$POOL_FILE" "$POOL_FILE.reserved"' EXIT
cat > "$POOL_FILE" <<'POOL'
8.8.8.8
1.1.1.1
POOL
is_public_ipv4 8.8.8.8 || fail "8.8.8.8 rejected by is_public_ipv4"
is_public_ipv4 1.1.1.1 || fail "1.1.1.1 rejected by is_public_ipv4"
validate_public_ip_pool "$POOL_FILE" || fail "valid global-unicast pool rejected"
for bad_ip in 0.1.2.3 10.0.0.1 100.64.0.1 127.0.0.1 169.254.1.1 172.16.0.1 192.0.2.1 192.168.1.1 198.18.0.1 198.51.100.1 203.0.113.1 224.0.0.1 240.0.0.1 255.255.255.255 300.1.1.1 1.2.3.4.5; do
    printf '%s\n' "$bad_ip" > "$POOL_FILE"
    if validate_public_ip_pool "$POOL_FILE" >/dev/null 2>&1; then
        fail "non-public or malformed pool address accepted: $bad_ip"
    fi
done
cat > "$POOL_FILE" <<'POOL'
8.8.8.8
8.8.8.8
POOL
if validate_public_ip_pool "$POOL_FILE" >/dev/null 2>&1; then
    fail "duplicate public IPv4 accepted"
fi
: > "$POOL_FILE"
if validate_public_ip_pool "$POOL_FILE" >/dev/null 2>&1; then
    fail "empty public IPv4 pool accepted"
fi
grep -Fq 'validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1' "$SCRIPT" || fail "initialization does not validate the pool"

PUBLIC_IP_FILE="$POOL_FILE"
RESERVED_IP_FILE="$POOL_FILE.reserved"
cat > "$POOL_FILE" <<'POOL'
8.8.8.8
1.1.1.1
POOL
printf '%s\n' '8.8.8.8' > "$RESERVED_IP_FILE"
validate_reserved_public_ip || fail "valid reserved server address rejected"
printf '%s\n' '9.9.9.9' > "$RESERVED_IP_FILE"
if validate_reserved_public_ip >/dev/null 2>&1; then
    fail "reserved server address outside the public pool accepted"
fi
rm -f "$RESERVED_IP_FILE"
if grep -Eq 'api\.ipify\.org|169\.254\.169\.254/latest/meta-data/public-ipv4' "$SCRIPT"; then
    fail "external NAT identity is still auto-discovered as a SNAT pool address"
fi
if [ "$(grep -Fc 'validate_public_ip_pool "$PUBLIC_IP_FILE" || return 1' "$SCRIPT")" -lt 2 ]; then
    fail "pool validation is not enforced during init and downstream allocation"
fi

validate_dns_servers "9.9.9.9, 1.1.1.1" || fail "valid custom DNS resolver list rejected"
[[ "$DNS_SERVERS_NORMALIZED" == "9.9.9.9, 1.1.1.1" ]] || fail "v8.1 DNS resolver normalization failed"
if validate_dns_servers "9.9.9.9,invalid" >/dev/null 2>&1; then fail "v8.1 accepted invalid DNS resolver"; fi
grep -Fq 'DNS = ${dns_servers}' "$SCRIPT" || fail "v8.1 generated profile does not use selected DNS upstreams"
grep -Fq 'AllowedIPs = 0.0.0.0/0' "$SCRIPT" || fail "v8.1 generated profile is not full tunnel"
pass "v8.1 custom DNS resolver is embedded in a full-tunnel client profile"

pass "public IPv4 pool rejects malformed, duplicate, private, special-use and documentation addresses"

# Chain initialization must propagate failures instead of silently succeeding.
CHAIN_HARNESS="$(
    {
        echo 'CHAIN_SNAT="WG_SNAT"'
        echo 'CHAIN_FORWARD="WG_FORWARD"'
        sed -n '/^_remove_legacy_dnat/,/^}/p' "$SCRIPT"
        sed -n '/^ensure_chains/,/^}/p' "$SCRIPT"
    }
)"
eval "$CHAIN_HARNESS"
MOCK_CHAINS=()
MOCK_JUMPS=()
MOCK_CHAIN_FAIL=""
iptables() {
    local cmd="$*"
    [[ "$cmd" == "$MOCK_CHAIN_FAIL" ]] && return 1
    case "$cmd" in
        "-t nat -L WG_SNAT" ) [[ " ${MOCK_CHAINS[*]} " == *" WG_SNAT "* ]] ;;
        "-L WG_FORWARD" ) [[ " ${MOCK_CHAINS[*]} " == *" WG_FORWARD "* ]] ;;
        "-t nat -N WG_SNAT" ) MOCK_CHAINS+=(WG_SNAT) ;;
        "-N WG_FORWARD" ) MOCK_CHAINS+=(WG_FORWARD) ;;
        "-t nat -C POSTROUTING -j WG_SNAT" ) [[ " ${MOCK_JUMPS[*]} " == *" POSTROUTING:WG_SNAT "* ]] ;;
        "-t nat -A POSTROUTING -j WG_SNAT" ) MOCK_JUMPS+=(POSTROUTING:WG_SNAT) ;;
        "-C FORWARD -j WG_FORWARD" ) [[ " ${MOCK_JUMPS[*]} " == *" FORWARD:WG_FORWARD "* ]] ;;
        "-A FORWARD -j WG_FORWARD" ) MOCK_JUMPS+=(FORWARD:WG_FORWARD) ;;
        "-t nat -C PREROUTING -j WG_DNAT" ) return 1 ;;
        "-t nat -L WG_DNAT" ) return 1 ;;
        "-t nat -D PREROUTING -j WG_DNAT" ) return 1 ;;
        * ) return 2 ;;
    esac
}
MOCK_CHAIN_FAIL="-t nat -N WG_SNAT"
if ensure_chains; then fail "SNAT chain creation failure was reported as success"; fi
MOCK_CHAINS=()
MOCK_JUMPS=()
MOCK_CHAIN_FAIL="-t nat -A POSTROUTING -j WG_SNAT"
if ensure_chains; then fail "POSTROUTING jump insertion failure was reported as success"; fi
MOCK_CHAIN_FAIL=""
MOCK_CHAINS=()
MOCK_JUMPS=()
ensure_chains || fail "chain initialization failed without injected fault"
[[ " ${MOCK_CHAINS[*]} " == *" WG_SNAT "* && " ${MOCK_CHAINS[*]} " == *" WG_FORWARD "* ]] || fail "managed chains were not created"
[[ " ${MOCK_JUMPS[*]} " == *" POSTROUTING:WG_SNAT "* && " ${MOCK_JUMPS[*]} " == *" FORWARD:WG_FORWARD "* ]] || fail "managed chain jumps were not installed"
pass "ensure_chains propagates chain and jump failures"

# Persistence failure must be reported to the caller.
SAVE_HARNESS="$(sed -n '/^save_rules() {/,/^}/p' "$SCRIPT")"
eval "$SAVE_HARNESS"
IPTABLES_RULES="${POOL_FILE}.save/rules.v4"
iptables-save() { printf '*filter\\nCOMMIT\\n'; }
netfilter-persistent() { return 1; }
warn() { :; }
if save_rules; then fail "netfilter-persistent failure was reported as success"; fi
netfilter-persistent() { return 0; }
save_rules || fail "successful firewall persistence was reported as failure"
pass "firewall persistence errors propagate"

# Exercise reconcile preflight and ensure failures propagate without clearing working rules.
RECONCILE_HARNESS="$(sed -n '/^reconcile_impl/,/^}/p' "$SCRIPT")"
eval "$RECONCILE_HARNESS"
RECONCILE_DIR="${POOL_FILE}.reconcile"
mkdir -p "$RECONCILE_DIR"
CONFIG_DIR="$RECONCILE_DIR/config"
STATE_DIR="$RECONCILE_DIR/state"
PUBLIC_IP_FILE="$RECONCILE_DIR/public-ips.txt"
mkdir -p "$CONFIG_DIR"
cat > "$PUBLIC_IP_FILE" <<'POOL'
198.51.100.10
POOL
cat > "$CONFIG_DIR/wg0.conf" <<'WG'
[Interface]
WG
MOCK_FLUSH_CALLS=0
ensure_chains() { return 0; }
get_wan_iface() { echo eth0; }
validate_public_ip_pool() { return 0; }
flush_wg_chains() { MOCK_FLUSH_CALLS=$((MOCK_FLUSH_CALLS + 1)); return 0; }
conf_exists() { [[ -f "$CONFIG_DIR/$1.conf" ]]; }
_add_forward() { return 0; }
iface_listen_port() { echo 51820; }
_add_input_rule() { return 0; }
_add_snat() { return 0; }
save_rules() { return 0; }
err() { :; }
warn() { :; }
ok() { :; }
printf '%s' '{broken json' > "$CONFIG_DIR/route_mappings_wg0.json"
if reconcile_impl 1; then fail "reconcile accepted malformed JSON mapping"; fi
[[ "$MOCK_FLUSH_CALLS" -eq 0 ]] || fail "reconcile flushed working rules before mapping preflight"
cat > "$CONFIG_DIR/route_mappings_wg0.json" <<'JSON'
{"192.168.88.2":"198.51.100.10"}
JSON
_add_input_rule() { return 1; }
if reconcile_impl 1; then fail "reconcile ignored INPUT rule insertion failure"; fi
_add_input_rule() { return 0; }
save_rules() { return 1; }
if reconcile_impl 1; then fail "reconcile ignored firewall persistence failure"; fi
save_rules() { return 0; }
reconcile_impl 1 || fail "reconcile failed with valid mappings and successful mocked operations"
pass "reconcile preflights JSON and propagates INPUT/persistence failures"

# Dynamic uninstall guards: cancellation, malformed JSON preflight, and stop failure.
UNINSTALL_HARNESS="$(sed -n '/^uninstall_all_impl/,/^}/p' "$SCRIPT")"
eval "$UNINSTALL_HARNESS"
UNINSTALL_DIR="${POOL_FILE}.uninstall"
CONFIG_DIR="$UNINSTALL_DIR/config"
STATE_DIR="$UNINSTALL_DIR/state"
mkdir -p "$CONFIG_DIR"
MOCK_SYSTEMCTL_CALLS=0
MOCK_IPTABLES_CALLS=0
systemctl() { MOCK_SYSTEMCTL_CALLS=$((MOCK_SYSTEMCTL_CALLS + 1)); return 1; }
iptables() { MOCK_IPTABLES_CALLS=$((MOCK_IPTABLES_CALLS + 1)); return 1; }
uninstall_persistence_service() { return 0; }
if ! uninstall_all_impl <<<"NO"; then fail "uninstall cancellation returned failure"; fi
[[ "$MOCK_SYSTEMCTL_CALLS" -eq 0 && "$MOCK_IPTABLES_CALLS" -eq 0 ]] || fail "uninstall cancellation performed destructive operations"
touch "$CONFIG_DIR/wg0.conf"
printf '%s' '{invalid json' > "$CONFIG_DIR/route_mappings_wg0.json"
MOCK_SYSTEMCTL_CALLS=0
MOCK_IPTABLES_CALLS=0
if uninstall_all_impl <<<"YES"; then fail "uninstall accepted malformed mapping JSON"; fi
[[ "$MOCK_SYSTEMCTL_CALLS" -eq 0 && "$MOCK_IPTABLES_CALLS" -eq 0 ]] || fail "malformed JSON was detected after system/firewall mutation"
[[ -f "$CONFIG_DIR/wg0.conf" && -f "$CONFIG_DIR/route_mappings_wg0.json" ]] || fail "malformed mapping preflight deleted configuration"
cat > "$CONFIG_DIR/route_mappings_wg0.json" <<'JSON'
{"192.168.88.2":"198.51.100.10"}
JSON
get_wan_iface() { echo eth0; }
iface_link_exists() { return 0; }
ip() { return 1; }
MOCK_SYSTEMCTL_CALLS=0
if uninstall_all_impl <<<"YES"; then fail "uninstall ignored an active interface stop failure"; fi
[[ "$MOCK_SYSTEMCTL_CALLS" -gt 0 ]] || fail "uninstall did not attempt to stop the interface"
[[ -f "$CONFIG_DIR/wg0.conf" && -f "$CONFIG_DIR/route_mappings_wg0.json" ]] || fail "stop failure deleted interface configuration"
pass "uninstall cancellation, JSON preflight, and interface-stop failure are fail-safe"

echo "v8.1 per-device SNAT / conntrack / no-inbound-DNAT checks passed"
