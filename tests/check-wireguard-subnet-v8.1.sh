#!/usr/bin/env bash
set -euo pipefail

SCRIPT="${1:-wireguard-subnet-SNAT-v8.1.sh}"
[ -f "$SCRIPT" ] || { echo "missing script: $SCRIPT" >&2; exit 1; }

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

bash -n "$SCRIPT"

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
grep -Fq 'iptables -t nat -D PREROUTING -j WG_DNAT' "$SCRIPT"

# Exercise the actual firewall helper functions with a stateful iptables mock.
HARNESS="$(
    {
        printf '%s\n' 'CHAIN_SNAT="WG_SNAT"' 'CHAIN_FORWARD="WG_FORWARD"'
        sed -n '/^_add_snat() {/,/^}/p' "$SCRIPT"
        sed -n '/^_del_snat() {/,/^}/p' "$SCRIPT"
        sed -n '/^_add_forward() {/,/^}/p' "$SCRIPT"
        sed -n '/^_del_forward() {/,/^}/p' "$SCRIPT"
    }
)"
debug() { :; }
eval "$HARNESS"

declare -a MOCK_RULES=()
iptables() {
    local -a args=("$@")
    local i action="" key
    for ((i=0; i<${#args[@]}; i++)); do
        case "${args[$i]}" in
            -C|-A|-D) action="${args[$i]}"; break ;;
        esac
    done
    [ -n "$action" ] || return 0
    key="${args[*]:0:i} ${args[*]:i+1}"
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
[ "${#MOCK_RULES[@]}" -eq 3 ] || fail "expected INVALID drop, outbound, and return Conntrack rules"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'WG_FORWARD -m conntrack --ctstate INVALID -j DROP' || fail "INVALID state is not dropped"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'WG_FORWARD -i wg0 -o eth0 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT' || fail "outbound Conntrack rule incorrect"
printf '%s\n' "${MOCK_RULES[@]}" | grep -Fq 'WG_FORWARD -i eth0 -o wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT' || fail "return path is not restricted to established/related"
if printf '%s\n' "${MOCK_RULES[@]}" | grep -Eq -- '-i eth0 .*--ctstate (NEW|NEW,ESTABLISHED)'; then
    fail "WAN-initiated new inbound sessions are allowed"
fi
_del_forward wg0 eth0
[ "${#MOCK_RULES[@]}" -eq 1 ] || fail "interface forwarding cleanup removed global INVALID guard or left interface rules"
pass "Conntrack blocks unsolicited inbound sessions and cleans interface-specific rules"

echo "v8.1 per-device SNAT / conntrack / no-inbound-DNAT checks passed"
