# singbox-H proxy server network resource allocation

The primary workload is proxy traffic: every configured proxy listener receives an independent policy-routing tuple so its outbound traffic can be pinned to the selected IPv4/IPv6 egress path. WireGuard is an optional endpoint mode and uses one additional tuple only when that protocol is selected.

## Dynamic allocation

The controller allocates marks, routing tables, and rule priorities at apply time while the global apply transaction lock is held. It no longer assumes that a fixed tuple is available merely because it belongs to a preferred numeric range.

The allocator:

1. Reads IPv4/IPv6 policy rules and the system routing-table alias file.
2. Detects occupied priorities, exact and masked fwmark rules, numeric table references, named table aliases, and non-empty routing tables.
3. Reuses tuples in the existing singbox-H ownership manifest only when the tuple is still consistent with the recorded ownership.
4. Allocates new tuples from bounded candidate pools when an existing tuple cannot safely be reused.
5. Fails closed if kernel state cannot be inspected or the pool is exhausted.

The default candidate pools are:

- fwmark: 5898240–5899000
- routing table: 59000–59999
- rule priority: 19000–19999

These are candidate pools, not reservations. A candidate is used only after checking the live kernel state. The same tuple is shared by IPv4 and IPv6 for one logical proxy listener, but each family is checked independently.

## Ownership and lifecycle

The generated egress worker persists the selected family/mark/table/priority tuples in egress-owned.tsv. The manifest remains the authority for cleanup. Cleanup deletes only exact recorded routes and protocol-99 rules; it never flushes a shared table or a broad priority/mark range.

Allocation occurs during the apply transaction, before the candidate proxy configuration is activated. If allocation fails, the active proxy config and running service remain unchanged. Apply, upgrade, and uninstall are serialized through the retained apply.lock coordination file.

## Optional WireGuard endpoint

When a WireGuard inbound or outbound is selected, the endpoint receives one additional dynamically allocated routing tuple. Ordinary proxy protocols do not reserve or depend on a WireGuard endpoint resource.

## Tests

```bash
python3 tests/test-singbox-H-resource-allocator.py
bash tests/test-singbox-H-egress-runtime.sh
bash tests/test-singbox-H-multiport-routing.sh
```

CI also exercises the allocator on Ubuntu 22.04/24.04 and Debian 12/13.
