# SOCKS5 automation policy

This is the first automation layer for SOCKS5. The intended operator workflow is
business-level: the administrator selects a service/user and the server scripts
supply technical details. The administrator does not type protocol credentials
or individual listener ports during normal provisioning.

## Global customizable credentials and port range

Copy `scripts/singbox-H-socks-defaults.example.sh` to
`/etc/singbox-H/socks-defaults.sh`, replace both CHANGE_ME values, and set
permissions:

```bash
sudo install -d -m 0700 /etc/singbox-H
sudo install -m 0600 scripts/singbox-H-socks-defaults.example.sh /etc/singbox-H/socks-defaults.sh
sudoedit /etc/singbox-H/socks-defaults.sh
```

The script variables define **one administrator-customizable global SOCKS5 username/password pair** and the inclusive port range. Every SOCKS5 listener created by this policy uses the same pair; credentials are not generated separately per service or per user. To change them, the administrator edits `/etc/singbox-H/socks-defaults.sh`. The example port range is 20000-29999. Do not commit production credentials to Git. Protect the file with owner `root:root` and mode `0600`. The port allocator stores allocations under
`/var/lib/singbox-H` with a private state file and an exclusive flock.

## Port allocation helper

```bash
sudo install -d -m 0700 /var/lib/singbox-H
sudo bash -c 'source /etc/singbox-H/socks-defaults.sh && python3 scripts/singbox-H-socks-port-allocator.py allocate --state-file "$SOCKS_PORT_STATE_FILE" --service-id customer-001 --start "$SOCKS_PORT_START" --end "$SOCKS_PORT_END" --listen-address "$SOCKS_LISTEN_ADDRESS"'
```

The allocator is deterministic per service ID, skips ports already allocated
in its registry and ports that cannot be bound at allocation time, and serializes
concurrent allocator invocations. Releasing an allocation is explicit:

```bash
python3 scripts/singbox-H-socks-port-allocator.py release --state-file /var/lib/singbox-H/socks-ports.json --service-id customer-001
```

The helper is a foundation, not yet wired into the interactive Bash wizard or
the live apply transaction. Do not treat an allocated port as an active listener
until the server config has been generated, validated by sing-box, applied, and
the service has passed its health check.

## Client configuration export

After the server config contains the SOCKS listener and matching global
credentials, export client files. The exporter receives the current global
username/password from the protected defaults file through environment variables
so they do not appear in process arguments:

```bash
sudo bash -c 'source /etc/singbox-H/socks-defaults.sh && SOCKS_USERNAME="$SOCKS_USERNAME" SOCKS_PASSWORD="$SOCKS_PASSWORD" python3 scripts/singbox-H-socks-client-export.py --server-config /etc/singbox-H/config.json --server proxy.example.com --output-dir /var/lib/singbox-H/client-export/customer-001'
```

The exporter produces sing-box JSON, compatible Mihomo YAML, a SOCKS5 URI, and
a base64 subscription text file. All files are mode 0600 and the export directory
is mode 0700. It refuses to export if the configured credentials do not match
the selected server-side SOCKS listener. If the server config contains multiple
SOCKS listeners, pass `--port` to select one.

These are SOCKS5-specific outputs. Other protocols require their own format
adapters and compatibility checks; no universal adapter is implied.

## Integration status

This batch adds tested primitives. The following work remains before end-to-end
automatic provisioning is complete:

- Load the protected defaults file from the main controller.
- Replace manual SOCKS credential and port prompts with policy-driven values.
- Allocate the port inside the existing apply lock/transaction and persist it
  alongside the active config so rollback cannot orphan allocations.
- Generate exports only after sing-box validation and successful service start.
- Implement global credential rotation as one locked transaction: validate the
  new pair, regenerate every managed SOCKS5 inbound, validate/apply, then rebuild
  all client artifacts; restore the prior defaults/config/exports on failure.
- Provide a safe admin command to rotate the shared global credentials and
  invalidate/reissue affected client artifacts.
