#!/usr/bin/env bash
set -euo pipefail

TUN_IFACE="${STRATA_GATEWAY_TUN:-strata-gw0}"
UPLINK_IFACE="${STRATA_GATEWAY_UPLINK:-}"
POOL_CIDR="${STRATA_TUNNEL_POOL_CIDR:-10.88.0.0/24}"
GATEWAY_IPV4="${STRATA_GATEWAY_IPV4:-10.88.0.1}"
MTU="${STRATA_GATEWAY_MTU:-1380}"
TABLE="strata_gateway"
STATE_FILE="${STRATA_GATEWAY_STATE_FILE:-/run/strata/gateway-sysctl.state}"

if [[ -z "$UPLINK_IFACE" ]]; then
  echo "STRATA_GATEWAY_UPLINK must name the administrator-selected upstream interface" >&2
  exit 2
fi
for iface in "$TUN_IFACE" "$UPLINK_IFACE"; do
  if [[ ! "$iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; then
    echo "Invalid interface name: $iface" >&2
    exit 2
  fi
done
if [[ "$TUN_IFACE" == "$UPLINK_IFACE" ]]; then
  echo "Gateway TUN and upstream interfaces must be different" >&2
  exit 2
fi
if [[ ! "$POOL_CIDR" =~ ^10\.[0-9]{1,3}\.[0-9]{1,3}\.0/24$ ]]; then
  echo "Only an explicit 10.x.x.0/24 tunnel pool is supported by this deployment script" >&2
  exit 2
fi
if ! ip link show dev "$UPLINK_IFACE" >/dev/null 2>&1; then
  echo "Upstream interface $UPLINK_IFACE does not exist" >&2
  exit 2
fi
if ! command -v nft >/dev/null 2>&1; then
  echo "nftables is required" >&2
  exit 2
fi
if ! command -v conntrack >/dev/null 2>&1; then
  echo "conntrack-tools is required for safe lease reuse" >&2
  exit 2
fi
if ! ip link show dev "$TUN_IFACE" >/dev/null 2>&1; then
  ip tuntap add dev "$TUN_IFACE" mode tun group strata
fi
if [[ ! "$GATEWAY_IPV4" =~ ^10\.[0-9]{1,3}\.[0-9]{1,3}\.1$ ]]; then
  echo "Gateway IPv4 must be the .1 address in the configured 10.x.x.0/24 pool" >&2
  exit 2
fi
EXPECTED_POOL="${GATEWAY_IPV4%.*}.0/24"
if [[ "$POOL_CIDR" != "$EXPECTED_POOL" ]]; then
  echo "Gateway address and tunnel pool do not describe the same /24 network" >&2
  exit 2
fi
if [[ ! "$MTU" =~ ^[0-9]{3,4}$ ]] || (( MTU < 576 || MTU > 9000 )); then
  echo "Invalid gateway MTU" >&2
  exit 2
fi
ip addr replace "$GATEWAY_IPV4/24" dev "$TUN_IFACE"
ip link set dev "$TUN_IFACE" mtu "$MTU" up

mkdir -p "$(dirname "$STATE_FILE")"
if [[ ! -f "$STATE_FILE" ]]; then
  {
    printf 'IP_FORWARD=%s\n' "$(sysctl -n net.ipv4.ip_forward)"
    printf 'ALL_FORWARDING=%s\n' "$(sysctl -n net.ipv4.conf.all.forwarding)"
    printf 'DEFAULT_FORWARDING=%s\n' "$(sysctl -n net.ipv4.conf.default.forwarding)"
    printf 'UPLINK_FORWARDING=%s\n' "$(sysctl -n "net.ipv4.conf.$UPLINK_IFACE.forwarding")"
    printf 'UPLINK_IFACE=%s\n' "$UPLINK_IFACE"
  } >"$STATE_FILE"
  chmod 0600 "$STATE_FILE"
fi
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.conf.all.forwarding=1 >/dev/null
sysctl -w "net.ipv4.conf.$TUN_IFACE.forwarding=1" >/dev/null
sysctl -w "net.ipv4.conf.$UPLINK_IFACE.forwarding=1" >/dev/null
nft delete table inet "$TABLE" 2>/dev/null || true
nft -f - <<NFT
table inet $TABLE {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "$TUN_IFACE" oifname "$UPLINK_IFACE" ip saddr $POOL_CIDR ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16, 100.64.0.0/10 } counter accept
    iifname "$UPLINK_IFACE" oifname "$TUN_IFACE" ip daddr $POOL_CIDR ct state established,related counter accept
    iifname "$TUN_IFACE" counter drop
    oifname "$TUN_IFACE" counter drop
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$UPLINK_IFACE" ip saddr $POOL_CIDR counter masquerade
  }
}
NFT

echo "Strata IPv4 forwarding/NAT enabled: $TUN_IFACE -> $UPLINK_IFACE ($POOL_CIDR)"
