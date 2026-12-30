#!/usr/bin/env bash
# Legacy client metadata and file lifecycle helpers; live NAT uses nftables only.

wg_client_snat_validate_client_name() {
    local client_name="$1"
    [[ -n "$client_name" && "$client_name" != "." && "$client_name" != ".." &&
       "$client_name" != */* && "$client_name" != *\\* &&
       ! "$client_name" =~ [[:cntrl:]] ]]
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
