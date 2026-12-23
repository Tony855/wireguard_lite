#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/singbox-H.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

write_release(){
  local file="$1" id="$2" version="$3"
  printf 'ID=%s\\nVERSION_ID=%s\\n' "$id" "$version" >"$file"
}
expect_supported(){
  local id="$1" version="$2" file="$TMP/os-release"
  write_release "$file" "$id" "$version"
  validate_supported_os "$file" || {
    echo "Expected supported OS: $id $version" >&2
    exit 1
  }
}
expect_unsupported(){
  local id="$1" version="$2" file="$TMP/os-release"
  write_release "$file" "$id" "$version"
  if validate_supported_os "$file" >/dev/null 2>&1; then
    echo "Unexpectedly accepted OS: $id $version" >&2
    exit 1
  fi
}

expect_supported ubuntu 22.04
expect_supported ubuntu 24.04
expect_supported ubuntu 26.04
expect_supported debian 12
expect_supported debian 13
expect_unsupported ubuntu 20.04
expect_unsupported ubuntu 21.10
expect_unsupported debian 11
expect_unsupported debian 10
expect_unsupported linuxmint 22
expect_unsupported ubuntu rolling
printf '%s\\n' 'singbox-H supported operating-system release tests passed'
