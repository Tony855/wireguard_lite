#!/usr/bin/env bash
# Native nftables backend. One collision-free inet table per WireGuard interface.
# Conntrack remains the kernel state and reverse-NAT engine.

wg_nft_validate() {
    local iface="$1" subnet="$2" public_ip="$3" ext_if="$4" subnet_ip
    IFS=/ read -r subnet_ip _ <<< "$subnet"
    wg_ip_pool_validate_interface "$iface" &&
        [[ "$subnet" =~ ^([0-9]{1,3}\.){3}0/24$ ]] &&
        wg_ip_pool_validate_ipv4 "$subnet_ip" &&
        wg_ip_pool_validate_ipv4 "$public_ip" &&
        [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]]
}

wg_nft_table_name() {
    local iface="$1" encoded
    wg_ip_pool_validate_interface "$iface" || return 2
    encoded="$(printf '%s' "$iface" | od -An -tx1 | tr -d ' \n')" || return 1
    printf 'wglt_%s' "$encoded"
}

wg_nft_ensure_objects() {
    local table="$1"
    if ! nft list table inet "$table" >/dev/null 2>&1; then
        nft add table inet "$table" || return 1
    fi
    if nft list chain inet "$table" forward 2>/dev/null | grep -q 'hook forward'; then
        :
    else
        nft add chain inet "$table" forward '{ type filter hook forward priority filter; policy accept; }' || return 1
    fi
    if nft list chain inet "$table" postrouting 2>/dev/null | grep -q 'hook postrouting'; then
        :
    else
        nft add chain inet "$table" postrouting '{ type nat hook postrouting priority srcnat; policy accept; }' || return 1
    fi
}

wg_nft_apply() (
    local iface="$1" subnet="$2" public_ip="$3" ext_if="$4" table lock_fd lock_dir="${WG_NFT_LOCK_DIR:-/run/lock}"
    wg_nft_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    command -v nft >/dev/null 2>&1 || return 127
    table="$(wg_nft_table_name "$iface")" || return 2
    mkdir -p "$lock_dir" || return 1
    exec {lock_fd}>"$lock_dir/$table.lock" || return 1
    flock -x "$lock_fd" || return 1
    wg_nft_ensure_objects "$table" || return 1

    # Rule replacement is one atomic nftables batch; unrelated tables are untouched.
    nft -f - <<NFT_RULES
flush chain inet $table forward
flush chain inet $table postrouting
add rule inet $table forward iifname "$iface" oifname "$ext_if" ip saddr $subnet ct state new,established,related accept
add rule inet $table forward iifname "$ext_if" oifname "$iface" ip daddr $subnet ct state established,related accept
add rule inet $table postrouting ip saddr $subnet oifname "$ext_if" snat to $public_ip
NFT_RULES
)

wg_nft_remove() (
    local iface="$1" table lock_fd tables lock_dir="${WG_NFT_LOCK_DIR:-/run/lock}"
    table="$(wg_nft_table_name "$iface")" || return 2
    command -v nft >/dev/null 2>&1 || return 127
    mkdir -p "$lock_dir" || return 1
    exec {lock_fd}>"$lock_dir/$table.lock" || return 1
    flock -x "$lock_fd" || return 1
    tables="$(nft list tables 2>/dev/null)" || return 1
    grep -qxF "table inet $table" <<< "$tables" || return 0
    nft delete table inet "$table" || return 1
)

wg_nft_flush_conntrack() {
    local source="$1" ip prefix
    [[ "$source" == */* ]] || return 2
    IFS=/ read -r ip prefix <<< "$source"
    wg_ip_pool_validate_ipv4 "$ip" || return 2
    [[ "$prefix" == 24 || "$prefix" == 32 ]] || return 2
    command -v conntrack >/dev/null 2>&1 || return 127
    conntrack -D -s "$source" >/dev/null 2>&1
}

# The rules file contains only the atomic rule replacement batch.
wg_nft_write_rules_file() {
    local target="$1" iface="$2" subnet="$3" public_ip="$4" ext_if="$5" tmp table
    wg_nft_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    table="$(wg_nft_table_name "$iface")" || return 1
    tmp="$(mktemp "$target.XXXXXX")" || return 1
    cat > "$tmp" <<NFT_RULES
flush chain inet $table forward
flush chain inet $table postrouting
add rule inet $table forward iifname "$iface" oifname "$ext_if" ip saddr $subnet ct state new,established,related accept
add rule inet $table forward iifname "$ext_if" oifname "$iface" ip daddr $subnet ct state established,related accept
add rule inet $table postrouting ip saddr $subnet oifname "$ext_if" snat to $public_ip
NFT_RULES
    chmod 600 "$tmp" && mv -f "$tmp" "$target" || {
        rm -f "$tmp"
        return 1
    }
}

# wg-quick invokes this helper at PostUp, including after reboot when nft tables are empty.
wg_nft_write_up_helper() {
    local target="$1" rules_file="$2" iface="$3" subnet="$4" public_ip="$5" ext_if="$6" table tmp
    wg_nft_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    table="$(wg_nft_table_name "$iface")" || return 1
    tmp="$(mktemp "$target.XXXXXX")" || return 1
    cat > "$tmp" <<NFT_HELPER
#!/usr/bin/env bash
set -euo pipefail
command -v nft >/dev/null 2>&1
lock_dir="\${WG_NFT_LOCK_DIR:-/run/lock}"
mkdir -p "\$lock_dir"
exec 9>"\$lock_dir/$table.lock"
flock -x 9
nft list table inet "$table" >/dev/null 2>&1 || nft add table inet "$table"
nft list chain inet "$table" forward 2>/dev/null | grep -q 'hook forward' || nft add chain inet "$table" forward '{ type filter hook forward priority filter; policy accept; }'
nft list chain inet "$table" postrouting 2>/dev/null | grep -q 'hook postrouting' || nft add chain inet "$table" postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'
nft -f "$rules_file"
NFT_HELPER
    chmod 700 "$tmp" && mv -f "$tmp" "$target" || {
        rm -f "$tmp"
        return 1
    }
}
