#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/singbox-H.sh"
source "$SCRIPT"
prompt_secret(){ local value; IFS= read -r value; printf '%s' "$value"; }
INBOUND_TYPE=wireguard
OUTBOUND_TYPE=socks
START_PORT=10000
PORT_COUNT=1
EGRESS_WANT4=true
EGRESS_WANT6=true
EGRESS_IPV4=""
EGRESS_IPV6=""
DEV4=eth0
DEV6=eth0
WIREGUARD_NEEDS_BOOTSTRAP_DNS=false
KEY_LOCAL='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
KEY_PEER1='AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE='
KEY_PEER2='AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI='
valid_input=$(cat <<EOF
$KEY_LOCAL
10.66.0.1/24,fd66::1/64
51820
1408
25
2


$KEY_PEER1

10.66.0.2/32,fd66::2/128


$KEY_PEER2

10.66.0.3/32,fd66::3/128
EOF
)
config=$(build_wireguard_endpoint <<<"$valid_input")
jq -e '.type=="wireguard" and .system==false and .listen_port==51820 and (.peers|length)==2' <<<"$config" >/dev/null
jq -e '.peers[0].public_key=="AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" and .peers[1].public_key=="AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="' <<<"$config" >/dev/null
jq -e '.peers[0].allowed_ips==["10.66.0.2/32","fd66::2/128"] and .peers[1].allowed_ips==["10.66.0.3/32","fd66::3/128"]' <<<"$config" >/dev/null
# Hostname resolution must remain enabled if a later peer uses a literal IP.
valid_input=$(cat <<EOF
$KEY_LOCAL
10.66.0.1/24,fd66::1/64
51820
1408
25
2
peer.example.com
51821
$KEY_PEER1

10.66.0.2/32
192.0.2.2
51822
$KEY_PEER2

10.66.0.3/32
EOF
)
config=$(build_wireguard_endpoint <<<"$valid_input")
jq -e '.domain_resolver.server=="wg-bootstrap" and .domain_resolver.strategy=="prefer_ipv4" and (.peers|length)==2' <<<"$config" >/dev/null
# Two peers may not claim overlapping AllowedIPs.
overlap_input=$(cat <<EOF
$KEY_LOCAL
10.66.0.1/24,fd66::1/64
51820
1408
25
2


$KEY_PEER1

10.66.0.2/24


$KEY_PEER2

10.66.0.3/32
EOF
)
if ( build_wireguard_endpoint <<<"$overlap_input" ) >/dev/null 2>&1; then
  echo "overlapping AllowedIPs across WireGuard peers unexpectedly accepted" >&2
  exit 1
fi
# Duplicate public keys must be rejected.
duplicate_input=$(cat <<EOF
$KEY_LOCAL
10.66.0.1/24,fd66::1/64
51820
1408
25
2


$KEY_PEER1

10.66.0.2/32


$KEY_PEER1

10.66.0.3/32
EOF
)
if ( build_wireguard_endpoint <<<"$duplicate_input" ) >/dev/null 2>&1; then
  echo "duplicate WireGuard peer public key unexpectedly accepted" >&2
  exit 1
fi
# Existing client-side WireGuard outbound remains a single peer with family defaults.
INBOUND_TYPE=mixed
OUTBOUND_TYPE=wireguard
client_input=$(cat <<EOF
$KEY_LOCAL
10.66.0.1/32,fd66::1/128

1408
25
peer.example.net
51820
$KEY_PEER1

EOF
)
config=$(build_wireguard_endpoint <<<"$client_input")
jq -e '(.peers|length)==1 and .peers[0].allowed_ips==["0.0.0.0/0","::/0"] and .listen_port==null and .domain_resolver.server=="wg-bootstrap"' <<<"$config" >/dev/null
printf '%s\n' 'WireGuard multi-peer generation and validation tests passed'

# create_config captures the endpoint builder in command substitution.
# The bootstrap DNS requirement must survive that subshell boundary.
TMP_CONFIG=$(mktemp)
trap 'rm -f "$TMP_CONFIG"' EXIT
CONFIG_FILE="$TMP_CONFIG"
BIN=/bin/true
INBOUND_TYPE=wireguard
OUTBOUND_TYPE=socks
START_PORT=51820
PORT_COUNT=1
EGRESS_WANT4=false
EGRESS_WANT6=false
build_wireguard_endpoint(){
  jq -n '{
    type:"wireguard",tag:"wg-endpoint",system:false,
    address:["10.66.0.1/24"],
    private_key:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    peers:[{
      address:"peer.example.com",port:51821,
      public_key:"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
      allowed_ips:["0.0.0.0/0"]
    }],
    routing_mark:5898261,
    domain_resolver:{server:"wg-bootstrap",strategy:"ipv4_only"}
  }'
}
build_outbound_template(){ jq -n '{type:"socks",tag:"outbound-template",server:"127.0.0.1",server_port:1080}'; }
create_config
jq -e '.dns.servers[0].tag=="wg-bootstrap" and .endpoints[0].domain_resolver.server=="wg-bootstrap"' "$CONFIG_FILE" >/dev/null
