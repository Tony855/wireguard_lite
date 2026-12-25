#!/usr/bin/env python3
"""Export client-importable SOCKS5 configurations from an active sing-box config.

Credentials are read from environment variables, not command-line arguments.
Generated files are private (0600) and the output directory is private (0700).
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote


def valid_host(value: str) -> str:
    if not value or any(ch in value for ch in "\r\n\x00/"):
        raise ValueError("server host must be an IP literal or DNS hostname")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if len(value) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*", value):
            raise ValueError("server host must be an IP literal or DNS hostname")
        return value


def atomic_private_write(path: Path, content: str) -> None:
    fd, temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def export(config_path: Path, host: str, port: int | None, username: str, password: str, out_dir: Path) -> list[Path]:
    # RFC 1929 encodes each credential as a 1-255 octet field. Reject control
    # characters so generated URIs and client formats cannot be line-injected.
    for label, value in (("SOCKS_USERNAME", username), ("SOCKS_PASSWORD", password)):
        encoded = value.encode("utf-8")
        if not encoded or len(encoded) > 255 or any(byte < 0x20 or byte == 0x7f for byte in encoded):
            raise ValueError(f"{label} must be 1-255 UTF-8 bytes without control characters")
    config = json.loads(config_path.read_text(encoding="utf-8"))
    inbounds = config.get("inbounds")
    if not isinstance(inbounds, list):
        raise ValueError("server config has no inbounds array")
    candidates = [item for item in inbounds if isinstance(item, dict) and item.get("type") == "socks"]
    if port is None:
        if len(candidates) != 1:
            raise ValueError("specify --port when the server config has zero or multiple SOCKS listeners")
        selected = candidates[0]
    else:
        matches = [item for item in candidates if item.get("listen_port") == port]
        if len(matches) != 1:
            raise ValueError("requested SOCKS listener port was not found in server config")
        selected = matches[0]
    listen_port = selected.get("listen_port")
    if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not 1 <= listen_port <= 65535:
        raise ValueError("selected SOCKS listener has an invalid listen_port")
    users = selected.get("users")
    if not isinstance(users, list) or not any(
        isinstance(item, dict) and item.get("username") == username and item.get("password") == password
        for item in users
    ):
        raise ValueError("global SOCKS credentials do not match the selected listener")
    server = valid_host(host)
    uri = f"socks5://{quote(username, safe='')}:{quote(password, safe='')}@{server}:{listen_port}#singbox-H"
    singbox = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "local-mixed", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": [{
            "type": "socks", "tag": "proxy", "server": server, "server_port": listen_port,
            "version": "5", "username": username, "password": password,
        }],
        "route": {"final": "proxy"},
    }
    # Quote every string to keep arbitrary host/credential characters safe in YAML.
    def q(value: str) -> str:
        return json.dumps(value, ensure_ascii=False)
    mihomo = "\n".join([
        "proxies:",
        f"  - name: {q('singbox-H SOCKS5')}",
        "    type: socks5",
        f"    server: {q(server)}",
        f"    port: {listen_port}",
        f"    username: {q(username)}",
        f"    password: {q(password)}",
        "    udp: false",
        "proxy-groups:",
        "  - name: PROXY",
        "    type: select",
        "    proxies:",
        f"      - {q('singbox-H SOCKS5')}",
        "rules:",
        "  - MATCH,PROXY",
        "",
    ])
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    files = {
        "client-singbox.json": json.dumps(singbox, ensure_ascii=False, indent=2) + "\n",
        "client-mihomo.yaml": mihomo,
        "socks5-uri.txt": uri + "\n",
        "subscription.txt": base64.b64encode((uri + "\n").encode()).decode() + "\n",
    }
    paths = []
    for name, content in files.items():
        target = out_dir / name
        atomic_private_write(target, content)
        paths.append(target)
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-config", required=True, type=Path)
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", type=int)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        username = os.environ.get("SOCKS_USERNAME", "")
        password = os.environ.get("SOCKS_PASSWORD", "")
        paths = export(args.server_config, args.server, args.port, username, password, args.output_dir)
        for path in paths:
            print(path)
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"SOCKS5 client export: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
