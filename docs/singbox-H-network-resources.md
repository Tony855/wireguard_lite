# singbox-H Linux routing resource ownership

The current server implementation keeps deterministic resource ranges for
per-port routing:

- fwmark base: `5898240`
- routing-table base: `59000`
- rule-priority base: `19000`

Each listener port receives one mark/table/priority tuple. A WireGuard endpoint,
when configured, receives the additional tuple at the index after the listener
range. These values are unchanged by the resource preflight checks.

Before adding a new policy rule, the generated egress worker verifies that:

1. The exact tuple is already present in singbox-H's previous ownership manifest,
   or the requested rule priority is unused.
2. The requested fwmark is not already used by another policy rule.
3. The requested routing table is not already referenced by a rule.
4. The routing table has no existing routes.

The table-reference check also resolves names from
`/etc/iproute2/rt_tables`. This matters because `ip rule show` may display a
named alias instead of the numeric table ID. An unrelated rule referencing the
same numeric table through its alias must block allocation.

The ownership manifest remains the authority for cleanup. Cleanup deletes only
the exact recorded route and protocol-99 rule; it does not flush shared tables
or broad rule ranges.

## Tests

```bash
bash tests/test-singbox-H-egress-runtime.sh
```
