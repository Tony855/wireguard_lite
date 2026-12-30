#!/usr/bin/env bash
# Shared public-IP pool with per-interface ownership records.
# Source this file; callers may set CONFIG_DIR and/or WG_IP_POOL_DIR.

wg_ip_pool_paths() {
    WG_IP_POOL_DIR="${WG_IP_POOL_DIR:-${CONFIG_DIR:-/etc/wireguard}/ip-pools}"
    WG_IP_POOL_FILE="${WG_IP_POOL_DIR}/public_ips.txt"
    WG_IP_POOL_MODE_FILE="${WG_IP_POOL_DIR}/allocation_mode.conf"
    WG_IP_POOL_LOCK_FILE="${WG_IP_POOL_DIR}/allocation.lock"
}

wg_ip_pool_validate_interface() {
    [[ "${1:-}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$ ]]
}

wg_ip_pool_validate_ipv4() {
    local ip="${1:-}" a b c d octet
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    IFS=. read -r a b c d <<< "$ip"
    for octet in "$a" "$b" "$c" "$d"; do
        (( 10#$octet <= 255 )) || return 1
    done
}

wg_ip_pool_used_file() {
    wg_ip_pool_validate_interface "${1:-}" || return 1
    printf '%s/%s/used_ips.txt\n' "$WG_IP_POOL_DIR" "$1"
}

wg_ip_pool_migrate_exclusive() (
    local mode file ip duplicate=0 tmp
    exec 9>"$WG_IP_POOL_LOCK_FILE"
    flock -x 9 || return 1
    IFS= read -r mode < "$WG_IP_POOL_MODE_FILE" || mode="exclusive"
    [[ "$mode" == "exclusive" ]] && return 0
    [[ "$mode" == "shared" ]] || return 1
    declare -A owners=()
    while IFS= read -r file; do
        [[ -f "$file" ]] || continue
        while IFS= read -r ip; do
            [[ -n "$ip" ]] || continue
            if [[ -n "${owners[$ip]+x}" && "${owners[$ip]}" != "$file" ]]; then
                printf 'Cannot migrate shared pool: %s is assigned to multiple interfaces (%s, %s).\\n' "$ip" "${owners[$ip]}" "$file" >&2
                duplicate=1
                break
            fi
            owners[$ip]="$file"
        done < "$file"
        (( duplicate )) && break
    done < <(find "$WG_IP_POOL_DIR" -mindepth 2 -maxdepth 2 -type f -name used_ips.txt -print)
    (( duplicate )) && return 1
    tmp="$(mktemp "${WG_IP_POOL_MODE_FILE}.XXXXXX")" || return 1
    printf 'exclusive\n' > "$tmp" || { rm -f "$tmp"; return 1; }
    chmod 600 "$tmp" && mv -f "$tmp" "$WG_IP_POOL_MODE_FILE"
)
wg_ip_pool_contains() {
    local target="${1:-}" line
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        line="${line//[[:space:]]/}"
        [[ "$line" == "$target" ]] && return 0
    done < "$WG_IP_POOL_FILE"
    return 1
}
wg_ip_pool_read_mode() {
    local mode="exclusive"
    if [[ -f "$WG_IP_POOL_MODE_FILE" ]]; then
        IFS= read -r mode < "$WG_IP_POOL_MODE_FILE" || :
    fi
    [[ "$mode" == "exclusive" || "$mode" == "shared" ]] || return 1
    printf '%s\n' "$mode"
}

wg_ip_pool_init() {
    wg_ip_pool_paths
    mkdir -p "$WG_IP_POOL_DIR" || return 1
    chmod 700 "$WG_IP_POOL_DIR" 2>/dev/null || :
    if [[ ! -f "$WG_IP_POOL_FILE" ]]; then
        if [[ -f "${CONFIG_DIR:-/etc/wireguard}/public_ips.txt" ]]; then
            cp -p "${CONFIG_DIR:-/etc/wireguard}/public_ips.txt" "$WG_IP_POOL_FILE" || return 1
        else
            : > "$WG_IP_POOL_FILE" || return 1
        fi
    fi
    if [[ ! -f "$WG_IP_POOL_MODE_FILE" ]]; then
        printf 'exclusive\n' > "$WG_IP_POOL_MODE_FILE" || return 1
    fi
    # Preserve legacy allocations as wg0 ownership; leave old files untouched for rollback.
    if [[ ! -f "$WG_IP_POOL_DIR/wg0/used_ips.txt" && -f "${CONFIG_DIR:-/etc/wireguard}/used_ips.txt" ]]; then
        mkdir -p "$WG_IP_POOL_DIR/wg0" || return 1
        cp -p "${CONFIG_DIR:-/etc/wireguard}/used_ips.txt" "$WG_IP_POOL_DIR/wg0/used_ips.txt" || return 1
    fi
    mkdir -p "$WG_IP_POOL_DIR/wg0" || return 1
    touch "$WG_IP_POOL_LOCK_FILE" || return 1
    chmod 600 "$WG_IP_POOL_LOCK_FILE" "$WG_IP_POOL_MODE_FILE" 2>/dev/null || :
}

wg_ip_pool_set_mode() (
    local new_mode="${1:-}" file ip duplicate=0 tmp
    [[ "$new_mode" == "exclusive" ]] || {
        echo "Invalid allocation mode: $new_mode" >&2
        return 2
    }
    wg_ip_pool_init || return 1
    exec 9>"$WG_IP_POOL_LOCK_FILE"
    flock -x 9 || return 1
    if [[ "$new_mode" == "exclusive" ]]; then
        declare -A owners=()
        while IFS= read -r file; do
            [[ -f "$file" ]] || continue
            declare -A seen_in_file=()
            while IFS= read -r ip; do
                [[ -n "$ip" ]] || continue
                if [[ -n "${seen_in_file[$ip]+x}" ]]; then
                    printf 'Cannot enable exclusive mode: duplicate record for %s in %s.\n' "$ip" "$file" >&2
                    duplicate=1
                    break
                fi
                seen_in_file[$ip]=1
                if [[ -n "${owners[$ip]+x}" && "${owners[$ip]}" != "$file" ]]; then
                    printf 'Cannot enable exclusive mode: %s is used by multiple interfaces.\n' "$ip" >&2
                    duplicate=1
                    break
                fi
                owners[$ip]="$file"
            done < "$file"
            (( duplicate )) && break
        done < <(find "$WG_IP_POOL_DIR" -mindepth 2 -maxdepth 2 -type f -name used_ips.txt -print)
        (( duplicate )) && return 1
    fi
    tmp="$(mktemp "${WG_IP_POOL_MODE_FILE}.XXXXXX")" || return 1
    printf '%s\n' "$new_mode" > "$tmp" || { rm -f "$tmp"; return 1; }
    chmod 600 "$tmp"
    mv -f "$tmp" "$WG_IP_POOL_MODE_FILE"
)

wg_ip_pool_reserve() (
    local iface="${1:-}" ip="${2:-}" mode file other
    wg_ip_pool_init || return 1
    wg_ip_pool_migrate_exclusive || { echo "IP pool cannot be used until shared allocations are made unique" >&2; return 1; }
    wg_ip_pool_validate_interface "$iface" || { echo "Invalid interface name" >&2; return 2; }
    wg_ip_pool_validate_ipv4 "$ip" || { echo "Invalid IPv4 address: $ip" >&2; return 2; }
    exec 9>"$WG_IP_POOL_LOCK_FILE"
    flock -x 9 || return 1
    wg_ip_pool_contains "$ip" || { echo "IP is not in the global pool: $ip" >&2; return 1; }
    file="$(wg_ip_pool_used_file "$iface")" || return 1
    mkdir -p "${file%/*}" || return 1
    [[ ! -s "$file" ]] || { echo "Interface already owns a public IP: $iface" >&2; return 1; }
    mode="$(wg_ip_pool_read_mode)" || return 1
    if [[ "$mode" == "exclusive" ]]; then
        while IFS= read -r other; do
            [[ "$other" == "$file" ]] && continue
            if grep -qxF "$ip" "$other" 2>/dev/null; then
                echo "IP is already assigned to another interface: $ip" >&2
                return 1
            fi
        done < <(find "$WG_IP_POOL_DIR" -mindepth 2 -maxdepth 2 -type f -name used_ips.txt -print)
    fi
    printf '%s\n' "$ip" >> "$file"
)

wg_ip_pool_allocate() (
    local iface="${1:-}" ip mode file other conflict
    wg_ip_pool_init || return 1
    wg_ip_pool_migrate_exclusive || { echo "IP pool cannot be used until shared allocations are made unique" >&2; return 1; }
    wg_ip_pool_validate_interface "$iface" || { echo "Invalid interface name" >&2; return 2; }
    exec 9>"$WG_IP_POOL_LOCK_FILE"
    flock -x 9 || return 1
    file="$(wg_ip_pool_used_file "$iface")" || return 1
    mkdir -p "${file%/*}" || return 1
    [[ ! -s "$file" ]] || { echo "Interface already owns a public IP: $iface" >&2; return 1; }
    mode="$(wg_ip_pool_read_mode)" || return 1
    while IFS= read -r ip || [[ -n "$ip" ]]; do
        ip="${ip%%#*}"
        ip="${ip//[[:space:]]/}"
        [[ -n "$ip" ]] || continue
        wg_ip_pool_validate_ipv4 "$ip" || continue
        grep -qxF "$ip" "$file" 2>/dev/null && continue
        conflict=0
        if [[ "$mode" == "exclusive" ]]; then
            while IFS= read -r other; do
                [[ "$other" == "$file" ]] && continue
                if grep -qxF "$ip" "$other" 2>/dev/null; then conflict=1; break; fi
            done < <(find "$WG_IP_POOL_DIR" -mindepth 2 -maxdepth 2 -type f -name used_ips.txt -print)
        fi
        (( conflict )) && continue
        printf '%s\n' "$ip" >> "$file" || return 1
        printf '%s\n' "$ip"
        return 0
    done < "$WG_IP_POOL_FILE"
    echo "No available public IP in allocation mode $mode" >&2
    return 1
)

wg_ip_pool_release() (
    local iface="${1:-}" ip="${2:-}" file tmp
    wg_ip_pool_init || return 1
    wg_ip_pool_validate_interface "$iface" || return 2
    wg_ip_pool_validate_ipv4 "$ip" || return 2
    exec 9>"$WG_IP_POOL_LOCK_FILE"
    flock -x 9 || return 1
    file="$(wg_ip_pool_used_file "$iface")" || return 1
    [[ -f "$file" ]] || return 0
    grep -qxF "$ip" "$file" || return 0
    tmp="$(mktemp "${file}.XXXXXX")" || return 1
    awk -v target="$ip" '$0 != target' "$file" > "$tmp" || { rm -f "$tmp"; return 1; }
    chmod 600 "$tmp"
    mv -f "$tmp" "$file"
)

wg_ip_pool_current_mode() {
    wg_ip_pool_init || return 1
    wg_ip_pool_read_mode
}
