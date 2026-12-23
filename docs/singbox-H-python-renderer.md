# singbox-H Python protocol renderer

`scripts/singbox-H-config-renderer.py` is a side-effect-free rendering layer for
validated version-1 singbox-H JSON models.

## Scope

The renderer converts protocol fields into sing-box protocol fragments:

- `inbounds`: one proxy inbound object per configured port.
- `outbound_template`: the selected outbound protocol template.
- `wireguard_endpoint`: a WireGuard endpoint object when WireGuard is selected
  as either the inbound or outbound protocol.

It covers Mixed, SOCKS, HTTP, VMess, VLESS, Shadowsocks, Trojan, Hysteria2,
TUIC, AnyTLS, Direct, and WireGuard.

## Usage

For non-WireGuard models:

```bash
python3 scripts/singbox-H-config-renderer.py config.json
```

For WireGuard models, the server resource allocator must supply the routing mark:

```bash
python3 scripts/singbox-H-config-renderer.py config.json \
  --wireguard-routing-mark 5898242
```

The routing mark is deliberately not allocated by the renderer. It is a
server-side Linux resource and remains owned by the existing controller.

## Migration boundary

This command currently renders protocol fragments only. It does **not** create
the complete sing-box configuration, DNS bootstrap server, routing rules,
egress address bindings, firewall policy, systemd units, or apply/rollback
transaction. The existing Bash controller remains authoritative for those
operations. The new renderer is not yet wired into `--preview-json` or
`--config-json`; that integration is a later migration step after the fragment
output is compared against the existing generated configuration and validated
with the pinned sing-box binary.

## Tests

```bash
python3 tests/test-singbox-H-config-renderer.py
```
