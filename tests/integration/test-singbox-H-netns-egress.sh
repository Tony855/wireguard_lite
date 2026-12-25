#!/usr/bin/env bash
# Optional privileged integration test: real policy routing and egress recovery
# CI invokes this through sudo so the namespace/capability check is meaningful.
# inside a disposable Linux network namespace. Safe to run on a server; no
# default route or firewall rule in the host namespace is changed.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/singbox-H.sh"
TMP="$(mktemp -d)"
NS="s5m-egress-$$"
HOST_IF="s5h$$"
NS_IF="s5n$$"
SERVER_PID=""

cleanup(){
  if [[ -n "$SERVER_PID" ]]; then kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; fi
  ip netns del "$NS" 2>/dev/null || true
  ip link del "$HOST_IF" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

skip(){
  echo "SKIP: $*"
  exit 0
}

[[ "$EUID" -eq 0 ]] || skip "network namespace integration requires root"
command -v ip >/dev/null 2>&1 || skip "iproute2 is not installed"
command -v python3 >/dev/null 2>&1 || skip "python3 is not installed"
command -v flock >/dev/null 2>&1 || skip "flock is not installed"

if ! ip netns add "$NS" 2>/dev/null; then
  skip "kernel/container does not permit creating network namespaces"
fi
if ! ip link add "$HOST_IF" type veth peer name "$NS_IF" 2>/dev/null; then
  skip "kernel/container does not permit creating veth interfaces"
fi
ip link set "$NS_IF" netns "$NS"
ip addr add 198.18.0.1/30 dev "$HOST_IF"
ip -6 addr add fd18::1/64 dev "$HOST_IF" nodad
ip link set "$HOST_IF" up
ip -n "$NS" addr add 198.18.0.2/30 dev "$NS_IF"
ip -n "$NS" -6 addr add fd18::2/64 dev "$NS_IF" nodad
ip -n "$NS" link set lo up
ip -n "$NS" link set "$NS_IF" up
ip -n "$NS" route add default via 198.18.0.1 dev "$NS_IF"
ip -n "$NS" -6 route add default dev "$NS_IF"
ip -n "$NS" -6 addr show dev "$NS_IF" scope global | grep -q "fd18::2/64"
ip -n "$NS" -6 route show default | grep -q "dev $NS_IF"

# Build a real egress worker with dynamic IPv4 and IPv6 resources. The test
# prefixes are confined to the veth pair and never replace the host routes.
cat >"$TMP/egress-runtime.sh" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
OWNED_FILE="$TMP/owned.tsv"
CONFIG_FILE="$TMP/nonexistent-config.json"
SINGBOX_BIN="/bin/true"
PROBE_STATE_FILE="$TMP/probe-state.tsv"
PROBE_TARGETS4="198.18.0.1:8443"
PROBE_TARGETS6="[fd18::1]:8444"
PROBE_FAILURE_THRESHOLD=2
PROBE_RECOVERY_THRESHOLD=2
ENDPOINT_ALLOW4=true
ENDPOINT_ALLOW6=true
OWNED=("4|5898240|59000|19000||||dynamic" "6|5898240|59000|19000||||dynamic")
EOF
sed -n '/^probe_egress(){/,/^EGRESS_RUNTIME$/p' "$SCRIPT" | sed '$d' >>"$TMP/egress-runtime.sh"
chmod 0700 "$TMP/egress-runtime.sh"

run_worker(){
  ip netns exec "$NS" bash "$TMP/egress-runtime.sh" start
}
assert_blackhole_only(){
  local family="$1" routes
  routes=$(ip -n "$NS" -"$family" route show table 59000)
  grep -Eq '^blackhole default.*metric 32767' <<<"$routes" || {
    echo "expected an IPv$family blackhole default route, got: $routes" >&2
    exit 1
  }
  if grep -Eq '^default (via |dev )' <<<"$routes"; then
    echo "IPv$family working default route exists while egress is expected to be locked: $routes" >&2
    exit 1
  fi
}
assert_working_and_blackhole(){
  local family="$1" routes
  routes=$(ip -n "$NS" -"$family" route show table 59000)
  if [[ "$family" == 4 ]]; then
    grep -Eq '^default via 198[.]18[.]0[.]1 dev .* src 198[.]18[.]0[.]2 metric 100' <<<"$routes" || {
      echo "IPv4 working policy route was not restored: $routes" >&2
      exit 1
    }
  else
    grep -Eq '^default dev .* src fd18::2 metric 100' <<<"$routes" || {
      echo "IPv6 working policy route was not restored: $routes" >&2
      exit 1
    }
  fi
  grep -Eq '^blackhole default.*metric 32767' <<<"$routes" || {
    echo "IPv$family fail-closed blackhole safety route is missing: $routes" >&2
    exit 1
  }
}

# With the TCP target down, two consecutive failures must remove the working
# route and leave only the blackhole route in the policy table.
run_worker
run_worker
assert_blackhole_only 4
assert_blackhole_only 6
[[ "$(awk -F'|' '$1==4 && $2==5898240 {print $3}' "$TMP/probe-state.tsv")" == 2 ]]
[[ "$(awk -F'|' '$1==4 && $2==5898240 {print $6}' "$TMP/probe-state.tsv")" == true ]]
[[ "$(awk -F'|' '$1==6 && $2==5898240 {print $3}' "$TMP/probe-state.tsv")" == 2 ]]
[[ "$(awk -F'|' '$1==6 && $2==5898240 {print $6}' "$TMP/probe-state.tsv")" == true ]]

# Bring up the physical-path probe target. One success must not unlock; the
# second consecutive success restores the working policy route.
cat >"$TMP/probe-server.py" <<'PYSERVER'
import selectors
import socket
selector = selectors.DefaultSelector()
for family, address, port in ((socket.AF_INET, "198.18.0.1", 8443), (socket.AF_INET6, "fd18::1", 8444)):
    server = socket.socket(family, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    server.bind((address, port))
    server.listen()
    selector.register(server, selectors.EVENT_READ)
while True:
    for key, _ in selector.select():
        conn, _ = key.fileobj.accept()
        conn.close()
PYSERVER
python3 "$TMP/probe-server.py" >"$TMP/probe-server.log" 2>&1 &
SERVER_PID=$!
ready=false
for _ in $(seq 1 30); do
  if python3 -c 'import socket; a=socket.create_connection(("198.18.0.1",8443),0.2); a.close(); b=socket.create_connection(("fd18::1",8444),0.2); b.close()' 2>/dev/null; then
    ready=true
    break
  fi
  sleep 0.1
done
[[ "$ready" == true ]] || { cat "$TMP/probe-server.log" >&2; echo "probe server did not start" >&2; exit 1; }

run_worker
assert_blackhole_only 4
assert_blackhole_only 6
[[ "$(awk -F'|' '$1==4 && $2==5898240 {print $7}' "$TMP/probe-state.tsv")" == 1 ]]
[[ "$(awk -F'|' '$1==6 && $2==5898240 {print $7}' "$TMP/probe-state.tsv")" == 1 ]]
run_worker
assert_working_and_blackhole 4
assert_working_and_blackhole 6
[[ "$(awk -F'|' '$1==4 && $2==5898240 {print $6}' "$TMP/probe-state.tsv")" == false ]]
[[ "$(awk -F'|' '$1==6 && $2==5898240 {print $6}' "$TMP/probe-state.tsv")" == false ]]
echo "PASS: Linux namespace IPv4/IPv6 egress failure, blackhole lock, and two-probe recovery"
