#!/usr/bin/env bash
# Interface-scoped SNAT and stateful forwarding. Linux conntrack owns reverse NAT.

# All live interface firewalling is implemented by the native nftables backend.
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/interface-nft.sh"

wg_iface_snat_validate() {
    wg_nft_validate "$@"
}

wg_iface_snat_apply() {
    wg_nft_apply "$@"
}

wg_iface_snat_remove() {
    local iface="${1:-}"
    wg_nft_remove "$iface"
}

wg_iface_snat_flush_conntrack() {
    local source="${1:-}" ip prefix
    [[ "$source" == */* ]] || return 2
    ip="${source%/*}"
    prefix="${source##*/}"
    wg_ip_pool_validate_ipv4 "$ip" || return 2
    [[ "$prefix" == 24 || "$prefix" == 32 ]] || return 2
    command -v conntrack >/dev/null 2>&1 || return 127
    conntrack -D -s "$source" >/dev/null 2>&1
}

wg_iface_snat_ensure_public_ip() {
    local public_ip="${1:-}" ext_if="${2:-}" ownership_file="${3:-}"
    local found owner_if owner_ip extra tmp lock_file added=0 has_record=0

    wg_ip_pool_validate_ipv4 "$public_ip" || return 2
    [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]] || return 2
    [[ -n "$ownership_file" ]] || return 2
    mkdir -p "$(dirname "$ownership_file")" || return 1
    lock_file="${ownership_file}.lock"
    (
        exec 9>"$lock_file" || exit 1
        flock -x 9 || exit 1

        # Never adopt an address that is already present without our ownership record.
        if [[ -f "$ownership_file" ]]; then
            has_record=1
            read -r owner_if owner_ip extra < "$ownership_file" || exit 1
            [[ -z "$extra" && "$owner_if" == "$ext_if" && "$owner_ip" == "$public_ip" ]] || {
                echo "Public IP ownership record conflicts with requested interface/address" >&2
                exit 1
            }
        fi

        found="$(ip -o -4 addr show dev "$ext_if" 2>/dev/null |
            awk -v ip="$public_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END{print found+0}')"
        if (( ! has_record )); then
            if [[ "$found" == 1 ]] || ip -o -4 addr show 2>/dev/null |
                awk -v ip="$public_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END{exit !found}'; then
                echo "Public IP $public_ip is already assigned without a matching ownership record" >&2
                exit 1
            fi
            ip address add "$public_ip/32" dev "$ext_if" || exit 1
            added=1
        elif [[ "$found" != 1 ]]; then
            if ip -o -4 addr show 2>/dev/null |
                awk -v ip="$public_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END{exit !found}'; then
                echo "Public IP $public_ip is assigned to a different interface" >&2
                exit 1
            fi
            ip address add "$public_ip/32" dev "$ext_if" || exit 1
            added=1
        fi

        # Existing ownership records are repaired only after verifying/re-adding the address.
        tmp="$(mktemp "${ownership_file}.XXXXXX")" || {
            (( added )) && ip address del "$public_ip/32" dev "$ext_if" >/dev/null 2>&1 || :
            exit 1
        }
        if ! printf '%s %s\n' "$ext_if" "$public_ip" > "$tmp"; then
            rm -f "$tmp"
            (( added )) && ip address del "$public_ip/32" dev "$ext_if" >/dev/null 2>&1 || :
            exit 1
        fi
        if ! chmod 600 "$tmp" || ! mv -f "$tmp" "$ownership_file"; then
            rm -f "$tmp"
            (( added )) && ip address del "$public_ip/32" dev "$ext_if" >/dev/null 2>&1 || :
            exit 1
        fi
    )
}

wg_iface_snat_release_public_ip() {
    local ownership_file="${1:-}" ext_if public_ip extra lock_file found_here=0 found_anywhere=0
    [[ -n "$ownership_file" ]] || return 2
    lock_file="${ownership_file}.lock"
    mkdir -p "$(dirname "$ownership_file")" || return 1
    (
        exec 9>"$lock_file" || exit 1
        flock -x 9 || exit 1
        [[ -f "$ownership_file" ]] || exit 0
        read -r ext_if public_ip extra < "$ownership_file" || exit 1
        [[ -n "$ext_if" && -n "$public_ip" && -z "$extra" ]] || {
            echo "Invalid public IP ownership record: $ownership_file" >&2
            exit 1
        }
        wg_ip_pool_validate_ipv4 "$public_ip" || exit 1
        [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]] || exit 1

        if ip -o -4 addr show dev "$ext_if" 2>/dev/null |
            awk -v ip="$public_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END{exit !found}'; then
            found_here=1
        fi
        if ip -o -4 addr show 2>/dev/null |
            awk -v ip="$public_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END{exit !found}'; then
            found_anywhere=1
        fi
        if (( found_anywhere && ! found_here )); then
            echo "Owned public IP $public_ip is present on a different interface; refusing release" >&2
            exit 1
        fi
        if (( found_here )); then
            ip address del "$public_ip/32" dev "$ext_if" || exit 1
        fi
        rm -f "$ownership_file" || exit 1
    )
}

wg_iface_snat_configure_config() {
    local config="$1" iface="$2" subnet="$3" public_ip="$4" ext_if="$5"
    local rules_file="${6:-}" helper_file table tmp
    wg_iface_snat_validate "$iface" "$subnet" "$public_ip" "$ext_if" || return 2
    [[ -f "$config" ]] || return 1
    rules_file="${rules_file:-${config%.conf}.nft}"
    helper_file="$(printf '%s' "$rules_file" | sed 's/\.nft$//')-nft-up.sh"
    table="$(wg_nft_table_name "$iface")" || return 1
    wg_nft_write_rules_file "$rules_file" "$iface" "$subnet" "$public_ip" "$ext_if" || return 1
    wg_nft_write_up_helper "$helper_file" "$rules_file" "$iface" "$subnet" "$public_ip" "$ext_if" || return 1
    tmp="$(mktemp "${config}.XXXXXX")" || return 1

    awk -v iface="$iface" -v subnet="$subnet" -v ip="$public_ip" -v ext="$ext_if" \
        -v rules="$rules_file" -v helper="$helper_file" -v table="$table" '
        /^# WG_INTERFACE_SNAT / { skip=7; next }
        /^# WG_INTERFACE_NFT / { skip=3; next }
        /^# WG_CLIENT_SNAT client=/ { skip=2; next }
        skip > 0 && /^(PreUp|PostUp|PreDown|PostDown)[[:space:]]*=/ { skip--; next }
        skip > 0 { skip=0 }
        # Remove only legacy hooks carrying this manager marker or the exact
        # interface subnet + egress tuple. Do not strip unrelated user hooks.
        /^(PreUp|PostUp|PreDown|PostDown)[[:space:]]*=/ &&
            index($0, "wireguard-lite:" iface) { next }
        /^(PreUp|PostUp|PreDown|PostDown)[[:space:]]*=/ &&
            index($0, "iptables") && index($0, "-s " subnet) &&
            index($0, "-o " ext) { next }
        /^ListenPort[[:space:]]*=/ && !inserted {
            print
            print "# WG_INTERFACE_NFT iface=" iface " public_ip=" ip " ext_if=" ext " subnet=" subnet
            print "PreUp = ip -4 addr show dev " ext " | grep -Fq " sprintf("%c",39) ip "/" sprintf("%c",39) " || ip address add " ip "/32 dev " ext
            print "PostUp = /bin/bash " helper
            print "PreDown = flock -x /run/lock/" table ".lock nft delete table inet " table " 2>/dev/null || true"
            inserted=1
            next
        }
        { print }
        END { if (!inserted) exit 3 }
    ' "$config" > "$tmp" || { rm -f "$tmp"; return 1; }

    chmod 600 "$tmp" && mv -f "$tmp" "$config" || {
        rm -f "$tmp"
        return 1
    }
}
