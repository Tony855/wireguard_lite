# singbox-H multi-user proxy authentication

This feature extends the version-1 JSON configuration model without changing its version number or breaking existing single-user configurations.

## Supported inbound protocols

| Protocol | Multi-user identity | Per-user credential |
|---|---|---|
| Mixed / SOCKS / HTTP | username | password |
| VMess / VLESS | name | UUID |
| Shadowsocks | name | password |
| Trojan / AnyTLS / Hysteria2 | name | password |
| TUIC | name | UUID + password |

Each listener in a configured port range receives the same declared user list. Listener tags and ports remain independent (`in-PORT`).

## JSON example

For a SOCKS inbound, replace the legacy `username` and `password` fields with a `users` array:

    {
      "model_version": 1,
      "inbound": {
        "protocol": "socks",
        "listen_address": "0.0.0.0",
        "start_port": 2080,
        "port_count": 1,
        "options": {
          "users": [
            {"username": "alice", "password": "replace-with-a-long-random-secret"},
            {"username": "bob", "password": "replace-with-another-long-random-secret"}
          ]
        }
      },
      "outbound": {"protocol": "direct", "options": {}},
      "egress": {"mode": "ipv4", "ipv4_addresses": ["203.0.113.10"], "ipv6_addresses": []}
    }

The documentation address above is illustrative and will be rejected by the model validator; use a globally routable address assigned to the host.

## Validation and compatibility

- The list must contain 1–256 users.
- Usernames/names must be unique within the listener and non-empty.
- Each user must supply the protocol-specific required credential fields.
- Legacy single-user fields remain supported.
- A `users` array cannot be mixed with legacy single-user credential fields.
- Unknown fields, duplicate identities, empty credentials, and oversized lists are rejected before the controller changes host state.
- Secrets are configuration data. Protect config files and backups. This feature does not add an account database, admin API, usage accounting, per-user traffic quotas, or a web panel.

## Apply and test

Validate and preview before applying:

    sudo bash ./singbox-H.sh --validate-json ./proxy.json
    sudo bash ./singbox-H.sh --preview-json ./proxy.json /usr/local/bin/sing-box
    sudo bash ./singbox-H.sh --config-json ./proxy.json

The preview path runs the generated full config through the supplied sing-box binary and does not change host routes or systemd services.
