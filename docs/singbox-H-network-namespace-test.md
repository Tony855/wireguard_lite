# singbox-H Linux network namespace integration test

Run the optional privileged integration test as root:

```bash
bash tests/integration/test-singbox-H-netns-egress.sh
```

The test creates one disposable network namespace and a veth pair using only
the reserved benchmark address range `198.18.0.0/30`. It does not replace the
host's default route or flush host firewall/routing rules. It exercises the
actual generated egress worker against Linux policy routing:

1. Two failed TCP probes remove the owned working route and leave the
   fail-closed blackhole route.
2. The probe target becomes reachable through the physical/main route.
3. The first successful recovery probe keeps the blackhole in place.
4. The second consecutive successful probe restores the working policy route.

The test skips with an explicit message when the environment cannot create
network namespaces or veth devices (for example, a restricted container or a
host without `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`). A skipped result is not counted
as real network validation. Run it on a Linux server with the required
capabilities before declaring production routing behavior verified.
