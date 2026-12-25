# singbox-H apply and egress concurrency control

## Apply transaction lock

The server controller uses `$STATE_DIR/apply.lock` as an advisory `flock`
lock. The lock is acquired before the transaction snapshot is created and is
held until either commit or rollback finishes. A second concurrent apply fails
fast instead of changing the config, generated egress worker, systemd units, or
route ownership state concurrently.

The lock descriptor is closed on both commit and rollback. If the process exits
unexpectedly, the kernel releases the advisory lock automatically. The lock
file is retained in the private state directory and has mode `0600`.

## Egress worker serialization

The generated egress worker has its own lock at
`egress-owned.tsv.lock`. This prevents timer-triggered and manually triggered
oneshot executions from changing policy routes at the same time.

Before an apply transaction replaces egress runtime files, it snapshots the
current service state, stops the egress timer, and stops/waits for the current
egress oneshot. Commit or rollback restores the prior enabled/active state.

The apply lock and egress runtime lock are intentionally separate: the apply
transaction restarts the egress oneshot before it commits, so making that worker
wait on the apply lock would deadlock the apply operation.

## Dependency and tests

`flock` is supplied by `util-linux` on the supported APT distributions and is
installed explicitly by the Ubuntu/Debian package path. The installer checks
for the executable before service installation.

Run:

```bash
bash tests/test-singbox-H-apply-lock.sh
bash tests/test-singbox-H-transaction.sh
```

## Uninstall serialization

Uninstall acquires the same apply lock before stopping units, cleaning owned routes,
and deleting managed configuration and runtime data. If an apply is active, uninstall
fails without changing service or filesystem state. The lock file and its parent
state directory are deliberately retained as a small coordination anchor: deleting
a file while its inode is locked would allow a concurrent process to create a new
lock file and bypass the exclusion. All other contents of the state directory are
removed.

## sing-box binary upgrade transaction

The manager's upgrade action downloads the selected release into a temporary
directory beside the active binary, verifies the release SHA-256 digest, and
checks the existing JSON configuration with the candidate binary before
changing the active executable. The replacement is an atomic same-filesystem
rename. If the service was active, the manager restarts it and checks its
active state. A failed restart restores the saved previous executable and
attempts to restart the previous version. The apply lock serializes this
operation against configuration apply and uninstall. The temporary candidate
and rollback copy are removed when the operation exits.
