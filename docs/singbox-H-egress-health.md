# singbox-H egress health and recovery policy

The generated egress worker performs an independent TCP reachability probe for
each managed IPv4/IPv6 egress resource. Each family has a configurable list of
literal IP-and-port targets; the probe succeeds when at least one target in the
selected family is reachable through the selected source address and routing
mark. It does not depend on DNS resolution.

Defaults:

- IPv4 targets: `1.1.1.1:443,8.8.8.8:443,9.9.9.9:443`
- IPv6 targets: `[2606:4700:4700::1111]:443,[2001:4860:4860::8888]:443,[2620:fe::fe]:443`
- Consecutive failure threshold: 2
- Consecutive recovery threshold: 2

The target lists and thresholds can be set through
`EGRESS_PROBE_TARGETS4`, `EGRESS_PROBE_TARGETS6`,
`EGRESS_PROBE_FAILURE_THRESHOLD`, and
`EGRESS_PROBE_RECOVERY_THRESHOLD` before applying configuration. The values
are embedded in the generated egress worker.

On repeated failure, the worker removes only the exact owned working route and
retains the managed blackhole route. Recovery probes use mark 0 so they test
the physical main route rather than the blackhole path. A single successful
probe no longer unlocks the family: the configured number of consecutive
successful probes must pass. Any failed recovery probe resets the success
streak. IPv4 and IPv6 counters are independent.

The probe state format has a seventh consecutive-success column. Existing
six-column state files are read as zero successful recovery probes, so an
upgrade cannot accidentally unlock a previously blackholed family.

## Tests

```bash
bash tests/test-singbox-H-egress-runtime.sh
```
