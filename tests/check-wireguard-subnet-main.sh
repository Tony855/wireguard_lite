#!/usr/bin/env bash
set -euo pipefail

SCRIPT="${1:-wireguard-subnet-SNAT.sh}"
[ -f "$SCRIPT" ] || { echo "missing main entry point: $SCRIPT" >&2; exit 1; }

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

bash -n "$SCRIPT"
grep -Fq 'readonly SCRIPT_VERSION="8.2.1"' "$SCRIPT" || fail "main entry point release version is not 8.2.1"
grep -Fq 'DNS = $dns_servers' "$SCRIPT" || fail "main entry point does not embed selected DNS upstreams"
grep -Fq 'AllowedIPs = 0.0.0.0/0' "$SCRIPT" || fail "main entry point is not full tunnel"
grep -Fq 'iptables -C FORWARD -i "$WAN_IFACE" -o "$iface" -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP' "$SCRIPT" || fail "reboot restore helper does not explicitly deny unsolicited WAN traffic"
if grep -Eq -- '--dport[[:space:]]+53|--sport[[:space:]]+53|--to-ports[[:space:]]+53|--on-port[[:space:]]+53' "$SCRIPT"; then
    fail "main entry point contains DNS-specific redirect/port translation"
fi
if grep -Eq '_add_dnat|_del_dnat|CHAIN_DNAT|DNAT --to-destination|iptables .* (-A|-I) PREROUTING|iptables .* -j DNAT' "$SCRIPT"; then
    fail "main entry point contains inbound DNAT implementation"
fi
if grep -Eq 'api\.ipify\.org|169\.254\.169\.254/latest/meta-data/public-ipv4' "$SCRIPT"; then
    fail "main entry point auto-discovers upstream NAT identity as SNAT pool"
fi
pass "main entry point release, DNS full-tunnel and no-inbound-DNAT contract"

HARNESS="$(
    {
        sed -n '/^get_default_wan_interface() {/,/^}/p' "$SCRIPT"
        sed -n '/^ensure_forwarding_rules() {/,/^}/p' "$SCRIPT"
        sed -n '/^ensure_device_snat() {/,/^}/p' "$SCRIPT"
    }
)"
eval "$HARNESS"
MOCK_RULES=()
MOCK_FAIL_RETURN=false
MOCK_FAIL_SNAT=false
log() { :; }
ip() { printf 'default via 192.0.2.1 dev eth0\n'; }
sysctl() { return 0; }
iptables() {
    local -a args=("$@") rule=()
    local action="" i existing
    for ((i=0; i<${#args[@]}; i++)); do case "${args[$i]}" in -C|-I|-D) action="${args[$i]}"; break;; esac; done
    rule=("${args[@]:0:i}" "${args[@]:i+1}")
    if [[ "$action" == "-I" ]]; then
        local -a normalized=()
        local skip_position=false token
        for token in "${rule[@]}"; do
            if [[ "$skip_position" == true ]]; then skip_position=false; continue; fi
            normalized+=("$token")
            case "$token" in POSTROUTING|FORWARD|INPUT|OUTPUT|PREROUTING) skip_position=true;; esac
        done
        rule=("${normalized[@]}")
    fi
    local key="${rule[*]}"
    if [[ "$action" == "-C" ]]; then
        for existing in "${MOCK_RULES[@]}"; do [[ "$existing" == "$key" ]] && return 0; done
        return 1
    fi
    if [[ "$action" == "-I" && "$key" == *"-o wg0"* && "$key" == *"ESTABLISHED,RELATED"* && "$MOCK_FAIL_RETURN" == true ]]; then return 1; fi
    if [[ "$action" == "-I" && "$key" == *"POSTROUTING"* && "$MOCK_FAIL_SNAT" == true ]]; then return 1; fi
    if [[ "$action" == "-I" ]]; then MOCK_RULES=("$key" "${MOCK_RULES[@]}"); return 0; fi
    if [[ "$action" == "-D" ]]; then
        local -a next=(); local removed=false
        for existing in "${MOCK_RULES[@]}"; do
            if [[ "$existing" == "$key" && "$removed" == false ]]; then removed=true; continue; fi
            next+=("$existing")
        done
        MOCK_RULES=("${next[@]}")
        [[ "$removed" == true ]]
        return
    fi
    return 2
}
ensure_forwarding_rules wg0 >/dev/null || fail "standard forward/return rules failed"
wan=$(get_default_wan_interface)
[[ "$wan" == eth0 ]] || fail "default WAN interface detection failed"
[[ "${#MOCK_RULES[@]}" -eq 3 ]] || fail "expected outbound, conntrack return, and inbound deny rules"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'FORWARD -i wg0 -o eth0 -j ACCEPT' || fail "WireGuard outbound rule missing"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'FORWARD -i eth0 -o wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT' || fail "Conntrack return rule missing"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'FORWARD -i eth0 -o wg0 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP' || fail "new/untracked WAN-to-WireGuard traffic is not explicitly denied"
if printf '%s\n' "${MOCK_RULES[@]}" | grep -Eq 'FORWARD -i eth0 -o wg0 -j ACCEPT|FORWARD -i eth0 -o wg0 .*--ctstate (NEW|NEW,ESTABLISHED,RELATED).* -j ACCEPT'; then fail "unsolicited WAN-to-WireGuard traffic allowed"; fi
pass "main entry point standard routing and Conntrack return path"

MOCK_RULES=()
MOCK_FAIL_RETURN=true
if ensure_forwarding_rules wg0 >/dev/null 2>&1; then fail "return-path insertion failure was reported as success"; fi
[[ "${#MOCK_RULES[@]}" -eq 0 ]] || fail "failed return-path setup left a partial outbound rule"
pass "main entry point rolls back partial forwarding setup"

MOCK_RULES=()
MOCK_FAIL_RETURN=false
ensure_device_snat wg0 192.168.50.2 198.51.100.10 eth0 || fail "per-device SNAT setup failed"
[[ "${#MOCK_RULES[@]}" -eq 1 ]] || fail "per-device SNAT was not added exactly once"
pass "main entry point verifies per-device SNAT insertion"

MOCK_RULES=()
MOCK_FAIL_SNAT=true
if ensure_device_snat wg0 192.168.50.3 198.51.100.11 eth0; then fail "SNAT insertion failure was reported as success"; fi
[[ "${#MOCK_RULES[@]}" -eq 0 ]] || fail "failed SNAT insertion left a rule"
pass "main entry point propagates SNAT insertion failure"
