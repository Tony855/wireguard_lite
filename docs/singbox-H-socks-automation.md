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

## Shared transaction lock descriptor (integration primitive)

The allocator accepts an inherited lock descriptor. The SOCKS5 provisioner now
opens and holds the same `/var/lib/singbox-H/apply.lock` used by the core, then
passes that descriptor to allocation and the core apply process. The lock remains
held by the provisioner through client export publication:

```bash
# Example only: FD 9 must already refer to the coordinator's locked apply.lock.
python3 scripts/singbox-H-socks-port-allocator.py allocate \\
  --state-file /var/lib/singbox-H/socks-ports.json \\
  --service-id customer-001 --start 20000 --end 29999 \\
  --listen-address 0.0.0.0 --lock-fd 9
```

The descriptor must be inherited by each child process. The allocator validates
that it references a regular file and does not close it. `singbox-H.sh` validates
the inherited descriptor and joins the same flock/open-file-description instead
of opening a second lock. The provisioner owns the descriptor and releases it only
after export has finished.

**Current transaction boundary:** the shared apply lock serializes the full
single-service bootstrap. The allocator preserves pre-existing stable allocations
when an attempted apply fails. Client export now stages all four artifacts in a
private sibling directory and publishes the directory as one generation; if the
publish step fails, the previous export directory is restored. The core still
commits its configuration transaction before export, so an export failure after a
successful apply retains the active listener and allocation for recovery rather
than claiming a cross-subsystem rollback. Multi-service CRUD remains disabled.

## Managed bootstrap command

The first managed SOCKS5 bootstrap command connects the global defaults, stable
port allocator, existing JSON model/apply transaction, and client exporter:

```bash
sudo python3 scripts/singbox-H-socks-provision.py --service-id customer-001 --server proxy.example.com
```

The command reads the protected defaults file, allocates a stable port, invokes
the existing `singbox-H.sh --config-json` transaction, and exports client files
only after that command reports a successful apply. It does not ask for protocol,
port, username, or password.

**Important current boundary:** this is an initial bootstrap only. To prevent
data loss, it refuses to run when the existing sing-box config is non-empty.
It currently creates one SOCKS5 listener with direct outbound; it does not yet
append to or manage multiple existing services. If client export fails after a
successful server apply, the listener and allocation are retained for recovery
rather than silently releasing a live port.

The Chinese manager exposes this as menu item 12. The bootstrap also sets a
guard checked only after the main controller has acquired its apply lock, closing
the check-then-apply race with another config writer. The allocator now participates in the same apply lock as the core. Allocation-state
and client-export snapshot/commit/rollback still need to be added before enabling
multi-service create/update/delete.

## Durable provisioning transaction journal

Every managed bootstrap now writes a secret-free transaction record under
`/var/lib/singbox-H/transactions` (or the selected `--state-dir`). Each record
is atomically replaced, fsynced, stored with mode `0600` in a mode `0700`
directory, and records only the service ID, transaction ID, timestamps, and
phase history. It never stores SOCKS usernames, passwords, or client artifacts.

The successful phase sequence is:

`prepared -> allocated -> core_applied -> exports_published -> committed`

If core apply fails, the provisioner releases only an allocation created by
that attempt and records `rolled_back`. If the core apply succeeds but export
fails, the active listener and allocation are retained and the journal records
`recovery_required`; this is intentional because removing the allocation
would orphan a live listener.

Inspect transaction records:

```bash
sudo python3 scripts/singbox-H-socks-transaction-journal.py list
sudo python3 scripts/singbox-H-socks-transaction-journal.py show --transaction-id <32-hex-id>
```

## Pre-transaction snapshots and recovery inspection

Before allocating a port or applying configuration, the provisioner now snapshots
three artifacts: the active sing-box config, SOCKS5 allocation registry, and
the selected service's client-export directory. Snapshot copies are stored below
`/var/lib/singbox-H/transactions/<transaction-id>.snapshots`; the snapshot
directory is mode `0700` and copied files are mode `0600`. Symlink sources,
symlinks inside export directories, and non-regular files are rejected.

The journal stores only snapshot metadata and the manifest path. The manifest
contains original paths, file hashes, and original permission bits; the snapshot
copies preserve the pre-transaction bytes. After allocation, the journal also
stores a secret-free service-scoped allocator delta: the service ID, registry
path, prior port (or null), and allocated port. This is enough to identify the
single service entry that the transaction intended to change, without recording
credentials or copying the full registry into the journal. To inspect whether
the live artifacts have changed since the snapshot and whether backup copies
remain intact:

```bash
sudo python3 scripts/singbox-H-socks-transaction-snapshot.py inspect \
  --manifest /var/lib/singbox-H/transactions/<transaction-id>.snapshots/manifest.json
```

Inspection is read-only. It reports `unchanged`, `changed_or_missing`,
`created_since_snapshot`, or `still_missing`, together with snapshot integrity.
It does not restore files automatically: restoration is intentionally withheld
until a guarded recovery workflow can verify that the current live state still
belongs to the interrupted transaction.

**Recovery limitation:** the journal makes interrupted transaction state visible
and auditable; it does not yet restore config/allocator/export snapshots
automatically. A process or host crash can leave a non-terminal phase that
requires operator review. Snapshot-backed automated recovery is the next
transaction milestone and is required before multi-service CRUD is enabled.

## Read-only interrupted-transaction recovery assessment

The recovery audit command evaluates a non-terminal transaction without changing
configuration, allocations, exports, journal phases, or service state:

```bash
sudo python3 scripts/singbox-H-socks-transaction-recovery-audit.py \
  --journal-dir /var/lib/singbox-H/transactions \
  --transaction-id <32-hex-id>
```

Possible decisions:

- `terminal_no_recovery`: the journal is already `committed` or
  `rolled_back`; no recovery action is indicated.
- `manual_review_required`: the snapshot is readable and intact, but the
  transaction cannot safely be restored automatically.
- `blocked_snapshot_corrupt`: one or more snapshot copies failed integrity
  verification; do not attempt restoration from this snapshot.

The audit rejects symlinks in journal/snapshot paths, non-regular snapshot
artifacts, manifest paths outside the transaction's private snapshot directory,
and backup paths that escape that directory. It reports whether live artifacts
still match their pre-transaction snapshots.

**Ownership checkpoints:** the provisioner now records secret-free SHA256
fingerprints for the active config, allocator registry, and service export
directory immediately after the `allocated`, `core_applied`, and
`exports_published` phases. The recovery audit compares the latest checkpoint
with the current live artifacts and reports `ownership_verified`,
`latest_checkpoint_phase`, and `ownership_conflicts`. If a file changed after
the last checkpoint, it is reported as a conflict. A crash between a mutation
and its checkpoint deliberately leaves that phase without an ownership proof.

The allocator module also exposes a compare-and-swap helper,
`compare_and_restore_service(...)`, which can restore or remove only one service
entry if its current value still equals the expected transaction value. It
preserves unrelated allocations, rejects port reuse collisions, and supports
idempotent retries. This helper is a tested primitive only; the recovery audit
does not call it and no operator-facing restore command is enabled yet.

**Important safety boundary:** this command remains deliberately read-only.
Ownership fingerprints and the service-scoped allocation delta help identify
later changes and the exact registry entry affected by this transaction.
However, the config and export restore executor, cross-artifact rollback
ordering, and crash-safe restore journal transitions are not yet implemented.
Therefore, even a matching checkpoint and allocator delta do not authorize
restoring snapshots. No `restore`, `rollback`,
or service reload is performed. A future recovery executor must revalidate
the config/export ownership fingerprints and service allocation delta under the
shared apply lock immediately before any atomic replacement.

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

Current implementation includes tested helper primitives and a safe single-service bootstrap. The following work remains before full multi-service automatic provisioning is complete:

- Extend the transaction coordinator with durable snapshots/journaling for config, allocator registry, and export generations so crash recovery can reconcile all three.
- Add non-destructive merge/update/delete for multiple managed SOCKS5 listeners without replacing unrelated protocols.
- Generate/rotate exports for every managed listener after successful validation and health checks; current atomic directory publication covers one service export generation.
- Implement global credential rotation as one locked transaction: validate the
  new pair, regenerate every managed SOCKS5 inbound, validate/apply, then rebuild
  all client artifacts; restore the prior defaults/config/exports on failure.
- Provide a safe admin command to rotate the shared global credentials and
  invalidate/reissue affected client artifacts.
\n## Read-only service inventory\n\nThe inventory command compares the persistent port-allocation registry with SOCKS listeners in the active sing-box JSON config. It reports registered services, missing listeners, duplicate/ambiguous listeners, and SOCKS listeners that are not represented in the registry. It never prints credentials and never modifies either input file.\n\n```bash\nsudo python3 scripts/singbox-H-socks-inventory.py\n# Return exit status 1 when drift is found (suitable for monitoring/CI):\nsudo python3 scripts/singbox-H-socks-inventory.py --strict\n```\n\nThis is an audit/diagnostic primitive, not create/update/delete support. A matching port is evidence of a listener, not proof that its credentials or outbound policy are correct. It intentionally does not repair drift or claim transactional consistency; the unified apply/allocator transaction remains a prerequisite for service lifecycle mutations.\n