#!/usr/bin/env bash
set -euo pipefail

script="wireguard-subnet-SNAT-v8.1.sh"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ -s "$script" ]] || fail "server script missing"
bash -n "$script" || fail "bash syntax check"
pass "bash syntax"

grep -Fq 'iptables -A "$CHAIN_FORWARD" -i "$wan" -o "$wg" -m conntrack' "$script" || \
    fail "stateful return-path rule missing"
grep -Fq -- '--ctstate ESTABLISHED,RELATED -j ACCEPT' "$script" || \
    fail "ESTABLISHED,RELATED return path missing"
grep -Fq 'iptables -A "$CHAIN_FORWARD" -i "$wan" -o "$wg" -j DROP' "$script" || \
    fail "WAN-to-WG default drop missing"
grep -Fq 'iptables -I FORWARD 1 -j "$CHAIN_FORWARD"' "$script" || \
    fail "WireGuard forwarding chain is not placed before general FORWARD rules"
pass "stateful standard-routing policy"

grep -Fq 'iptables -t nat -A "$CHAIN_SNAT"' "$script" || \
    fail "SNAT rule missing"
grep -Fq 'iptables -t nat -C POSTROUTING -j "$CHAIN_SNAT"' "$script" || \
    fail "POSTROUTING SNAT hook missing"
pass "SNAT-only outbound NAT"

if grep -Eq -- '(^|[[:space:]])-j[[:space:]]+DNAT|--to-destination|CHAIN_DNAT|_add_dnat|_del_dnat' "$script"; then
    fail "active DNAT implementation remains"
fi
if grep -Fq 'iptables -t nat -A PREROUTING' "$script"; then
    fail "PREROUTING DNAT hook remains"
fi
pass "no active DNAT or inbound port mapping"

if grep -Fq 'iptables -D INPUT -p udp --dport' "$script"; then
    fail "unscoped INPUT deletion could remove another service rule"
fi
pass "INPUT cleanup remains interface-scoped"

grep -Fq 'ip -4 addr show scope global' "$script" || \
    fail "public address discovery must use local globally-scoped interface addresses"
if grep -Eq 'api\.ipify\.org|169\.254\.169\.254/latest/meta-data/public-ipv4' "$script"; then
    fail "external observed/metadata address must not be auto-added to SNAT pool"
fi
pass "SNAT pool discovery avoids unverified external public IP"

printf 'All static regression checks passed.\n'
