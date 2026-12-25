# singbox-H Linux network namespace integration test

Run the optional privileged integration test as root:

```bash
bash tests/integration/test-singbox-H-netns-egress.sh
```

The test creates one disposable network namespace and a veth pair using only
the reserved benchmark IPv4 range `198.18.0.0/30` and IPv6 ULA prefix
`fd18::/64`. It does not replace the host's default routes or flush host
firewall/routing rules. It exercises the
actual generated egress worker against Linux policy routing:

1. Two failed TCP probes for each address family remove the owned working
   route and leave the family-specific fail-closed blackhole route.
2. IPv4 and IPv6 probe targets become reachable through their physical/main
   routes.
3. The first successful recovery probe keeps each blackhole in place.
4. The second consecutive successful probe restores each working policy route.

The test skips with an explicit message when the environment cannot create
network namespaces or veth devices (for example, a restricted container or a
host without `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`). A skipped result is not counted
as real network validation. Run it on a Linux server with the required
capabilities before declaring production routing behavior verified.
