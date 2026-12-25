# singbox-H Python protocol renderer

`scripts/singbox-H-config-renderer.py` is a side-effect-free rendering layer for
validated version-1 singbox-H JSON models.

## Scope

The renderer converts protocol fields into sing-box protocol fragments:

- `inbounds`: one proxy inbound object per configured port, with one or more protocol-authenticated users per listener.
- `outbound_template`: the selected outbound protocol template.
- `wireguard_endpoint`: a WireGuard endpoint object when WireGuard is selected
  as either the inbound or outbound protocol.

It covers Mixed, SOCKS, HTTP, VMess, VLESS, Shadowsocks, Trojan, Hysteria2,
TUIC, AnyTLS, Direct, and WireGuard. Inbound user arrays are validated and rendered
per protocol; legacy single-user fields remain backward compatible.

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

The renderer is now used by both `--preview-json` and `--config-json`.
Those entry points load the validated JSON model directly into the server
controller; they no longer translate the model into a simulated sequence of
interactive Bash answers.

The renderer still produces protocol fragments only. It does **not** create
the complete sing-box configuration, DNS bootstrap server, routing rules,
egress address bindings, firewall policy, systemd units, or apply/rollback
transaction. The Bash controller remains authoritative for those operations.
Interactive terminal configuration also remains on the original Bash builders
for compatibility.

`scripts/singbox-H-config-cli.py` is retained as a standalone legacy-builder
compatibility adapter and regression-tested, but it is no longer in the live
JSON validate/preview/apply path.

## Tests

```bash
python3 tests/test-singbox-H-config-renderer.py
```
