#!/usr/bin/env bash
# Client-scoped SNAT persistence helpers for wireguard-lite.sh.

wg_client_snat_validate_client_name() {
    local client_name="$1"
    [[ -n "$client_name" && "$client_name" != "." && "$client_name" != ".." &&
       "$client_name" != */* && "$client_name" != *\\* &&
       ! "$client_name" =~ [[:cntrl:]] ]]
}
wg_client_snat_validate() {
    local client_ip="${1:-}" nat_ip="${2:-}" ext_if="${3:-}"
    wg_ip_pool_validate_ipv4 "$client_ip" &&
        wg_ip_pool_validate_ipv4 "$nat_ip" &&
        [[ "$ext_if" =~ ^[a-zA-Z0-9_.:-]{1,15}$ ]]
}

wg_client_snat_rule() {
    local client_ip="$1" nat_ip="$2" ext_if="$3"
    printf '%s\n' "-s $client_ip/32 -o $ext_if -j SNAT --to-source $nat_ip"
}

wg_client_snat_add_config() {
    local config="$1" client_ip="$2" nat_ip="$3" ext_if="$4"
    wg_client_snat_validate "$client_ip" "$nat_ip" "$ext_if" || return 2
    [[ -f "$config" ]] || return 1
    local tmp marker
    tmp="$(mktemp "${config}.XXXXXX")" || return 1
    marker="# WG_CLIENT_SNAT client=$client_ip nat=$nat_ip iface=$ext_if"
    awk -v client="$client_ip" -v marker="$marker" -v ext="$ext_if" -v nat="$nat_ip" '
        index($0, "# WG_CLIENT_SNAT client=" client " ") { skip=2; next }
        skip > 0 { skip--; next }
        /^\[Peer\][[:space:]]*$/ && !inserted {
            print marker
            print "PostUp = iptables -t nat -C POSTROUTING -s " client "/32 -o " ext " -j SNAT --to-source " nat " || iptables -t nat -I POSTROUTING 1 -s " client "/32 -o " ext " -j SNAT --to-source " nat
            print "PostDown = iptables -t nat -D POSTROUTING -s " client "/32 -o " ext " -j SNAT --to-source " nat " 2>/dev/null || true"
            inserted=1
        }
        { print }
        END {
            if (!inserted) {
                print marker
                print "PostUp = iptables -t nat -C POSTROUTING -s " client "/32 -o " ext " -j SNAT --to-source " nat " || iptables -t nat -I POSTROUTING 1 -s " client "/32 -o " ext " -j SNAT --to-source " nat
                print "PostDown = iptables -t nat -D POSTROUTING -s " client "/32 -o " ext " -j SNAT --to-source " nat " 2>/dev/null || true"
            }
        }
    ' "$config" > "$tmp" || { rm -f "$tmp"; return 1; }
    chmod 600 "$tmp" && mv -f "$tmp" "$config"
}

wg_client_snat_remove_config() {
    local config="$1" client_ip="$2"
    wg_ip_pool_validate_ipv4 "$client_ip" || return 2
    [[ -f "$config" ]] || return 1
    local tmp
    tmp="$(mktemp "${config}.XXXXXX")" || return 1
    awk -v client="$client_ip" '
        index($0, "# WG_CLIENT_SNAT client=" client " ") { skip=2; next }
        skip > 0 { skip--; next }
        { print }
    ' "$config" > "$tmp" || { rm -f "$tmp"; return 1; }
    chmod 600 "$tmp" && mv -f "$tmp" "$config"
}

wg_client_snat_apply() {
    local client_ip="$1" nat_ip="$2" ext_if="$3"
    wg_client_snat_validate "$client_ip" "$nat_ip" "$ext_if" || return 2
    local check_status
    if iptables -t nat -C POSTROUTING -s "$client_ip/32" -o "$ext_if" -j SNAT --to-source "$nat_ip" 2>/dev/null; then
        return 0
    else
        check_status=$?
    fi
    # Only exit status 1 means the exact rule is absent. Any other status
    # indicates an iptables error and must not trigger a potentially unsafe insert.
    [[ "$check_status" -eq 1 ]] || return "$check_status"
    iptables -t nat -I POSTROUTING 1 -s "$client_ip/32" -o "$ext_if" -j SNAT --to-source "$nat_ip"
}

wg_client_snat_remove_runtime() {
    local client_ip="$1" nat_ip="$2" ext_if="$3" check_status
    wg_client_snat_validate "$client_ip" "$nat_ip" "$ext_if" || return 2
    while :; do
        if iptables -t nat -C POSTROUTING -s "$client_ip/32" -o "$ext_if" -j SNAT --to-source "$nat_ip" 2>/dev/null; then
            iptables -t nat -D POSTROUTING -s "$client_ip/32" -o "$ext_if" -j SNAT --to-source "$nat_ip" || return 1
        else
            check_status=$?
            # iptables -C returns 1 when the exact rule is absent. Other
            # failures are operational errors and must not be treated as success.
            [[ "$check_status" -eq 1 ]] && return 0
            return "$check_status"
        fi
    done
}
# Move client artifacts into a hidden quarantine directory before releasing
# the public IP. A failed second move restores the first artifact.
wg_client_snat_stage_client_files() {
    local client_file="${1:-}" stage_dir
    [[ -n "$client_file" && -f "$client_file" ]] || return 2
    stage_dir="$(mktemp -d "${client_file%/*}/.client-delete.XXXXXX")" || return 1
    mv -- "$client_file" "$stage_dir/client.conf" || {
        rmdir "$stage_dir" 2>/dev/null || true
        return 1
    }
    if [[ -e "${client_file}.png" || -L "${client_file}.png" ]]; then
        if ! mv -- "${client_file}.png" "$stage_dir/client.png"; then
            mv -- "$stage_dir/client.conf" "$client_file" || return 2
            rmdir "$stage_dir" 2>/dev/null || true
            return 1
        fi
    fi
    printf '%s\n' "$stage_dir"
}

# Finalize the staged deletion only after the IP reservation operation succeeds.
wg_client_snat_purge_staged_client_files() {
    local stage_dir="${1:-}"
    [[ -n "$stage_dir" && -d "$stage_dir" && "${stage_dir##*/}" == .client-delete.* ]] || return 2
    rm -rf -- "$stage_dir"
}

# Restore the previous interface config and runtime state after syncconf rejects a delete.
# Return codes: 1=config restore failed, 2=restored config could not be synced, 3=SNAT restore failed.
wg_client_snat_restore_delete_transaction() {
    local iface="${1:-}" original_conf="${2:-}" rollback_conf="${3:-}"
    local client_ip="${4:-}" nat_ip="${5:-}" ext_if="${6:-}"
    mv "$rollback_conf" "$original_conf" || {
        [[ -n "$nat_ip" && -n "$ext_if" ]] && wg_client_snat_apply "$client_ip" "$nat_ip" "$ext_if" || true
        return 1
    }
    if ! wg syncconf "$iface" <(wg-quick strip "$iface") 2>/dev/null; then
        [[ -n "$nat_ip" && -n "$ext_if" ]] && wg_client_snat_apply "$client_ip" "$nat_ip" "$ext_if" || true
        return 2
    fi
    if [[ -n "$nat_ip" && -n "$ext_if" ]] &&
       ! wg_client_snat_apply "$client_ip" "$nat_ip" "$ext_if"; then
        return 3
    fi
    return 0
}

# Complete client-file cleanup only after its independent SNAT IP reservation is released.
# On release failure the hidden staged directory is intentionally retained for recovery.
wg_client_snat_finalize_client_delete() {
    local client_file="${1:-}" iface="${2:-}" nat_ip="${3:-}" staged_dir
    staged_dir="$(wg_client_snat_stage_client_files "$client_file")" || return 1
    if [[ -n "$nat_ip" ]]; then
        if ! wg_ip_pool_release "$iface" "$nat_ip"; then
            printf '公网IP占用记录释放失败；客户端文件暂存于: %s\n' "$staged_dir" >&2
            return 1
        fi
    fi
    if ! wg_client_snat_purge_staged_client_files "$staged_dir"; then
        printf '公网IP已释放，但客户端暂存目录清理失败: %s\n' "$staged_dir" >&2
        return 1
    fi
}

wg_client_snat_find_iface() {
    local config="${1:-}" client_ip="${2:-}" nat_ip="${3:-}"
    wg_ip_pool_validate_ipv4 "$client_ip" && wg_ip_pool_validate_ipv4 "$nat_ip" || return 2
    [[ -f "$config" ]] || return 1
    awk -v client="$client_ip" -v nat="$nat_ip" '
        index($0, "# WG_CLIENT_SNAT client=" client " ") {
            if (match($0, /iface=[^ ]+/)) {
                print substr($0, RSTART+6, RLENGTH-6)
                found=1
                exit
            }
        }
        /^PostDown[[:space:]]*=/ && index($0, "-s " client "/32") && index($0, "--to-source " nat) {
            line=$0
            sub(/^.* -o /, "", line)
            split(line, fields, /[[:space:]]+/)
            if (fields[1] != "") legacy_iface=fields[1]
        }
        END { if (!found && legacy_iface != "") print legacy_iface }
    ' "$config"
}
