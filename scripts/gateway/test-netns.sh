#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this integration test as root (for example: sudo bash scripts/gateway/test-netns.sh <binary>)" >&2
  exit 2
fi
BINARY="${1:-native/rust-linux/target/release/strata-native}"
ROOT="$(pwd)"
GW_NS="strata-gw-gateway"
UP_NS="strata-gw-upstream"
TUN="strata-gw0"
UPLINK="strata-veth0"
PEER="strata-veth1"
SOCKET_DIR="/run/strata-gateway-netns"
STATE_FILE="$SOCKET_DIR/gateway-sysctl.state"
SOCKET="$SOCKET_DIR/gateway.sock"
OLD_FORWARD="0"

if [[ ! -x "$BINARY" ]]; then
  echo "Linux binary not found or not executable: $BINARY" >&2
  exit 2
fi
command -v ip >/dev/null
command -v nft >/dev/null
command -v conntrack >/dev/null
command -v python3 >/dev/null
if [[ ! -c /dev/net/tun ]]; then
  modprobe tun >/dev/null 2>&1 || true
fi
if [[ ! -c /dev/net/tun ]]; then
  mknod /dev/net/tun c 10 200
  chmod 0666 /dev/net/tun
fi

cleanup() {
  local exit_status=$?
  set +e
  if [[ "$exit_status" -ne 0 ]]; then
    echo "Gateway network-namespace diagnostics (exit $exit_status):" >&2
    [[ -f /tmp/strata-gateway-sidecar.log ]] && cat /tmp/strata-gateway-sidecar.log >&2
    [[ -f /tmp/strata-gateway-upstream.log ]] && cat /tmp/strata-gateway-upstream.log >&2
    ip -n "$GW_NS" -s link show "$TUN" >&2
    ip -n "$GW_NS" -s link show "$UPLINK" >&2
    ip -n "$GW_NS" route show >&2
    ip -n "$GW_NS" route get 198.51.100.2 >&2
    ip netns exec "$GW_NS" sysctl net.ipv4.ip_forward net.ipv4.conf.all.forwarding net.ipv4.conf.strata-gw0.forwarding net.ipv4.conf.strata-veth0.forwarding >&2
    ip -n "$UP_NS" -s link show "$PEER" >&2
    ip netns exec "$UP_NS" ss -lunp >&2
    ip netns exec "$GW_NS" nft list table inet strata_gateway >&2
    ip netns exec "$GW_NS" conntrack -L -f ipv4 2>/dev/null | grep -E '10\.88\.0\.(10|11)|198\.51\.100\.2' >&2 || true
  fi
  if [[ -n "${GATEWAY_PID:-}" ]]; then
    kill "$GATEWAY_PID" >/dev/null 2>&1
    wait "$GATEWAY_PID" >/dev/null 2>&1
  fi
  if [[ -n "${UPSTREAM_PID:-}" ]]; then
    kill "$UPSTREAM_PID" >/dev/null 2>&1
    wait "$UPSTREAM_PID" >/dev/null 2>&1
  fi
  if ip netns list | grep -q "^$GW_NS"; then
    ip netns exec "$GW_NS" env STRATA_GATEWAY_TUN="$TUN" STRATA_GATEWAY_STATE_FILE="$STATE_FILE" bash "$ROOT/scripts/gateway/cleanup-forwarding.sh" >/dev/null 2>&1
    fi
  ip netns delete "$GW_NS" >/dev/null 2>&1
  ip netns delete "$UP_NS" >/dev/null 2>&1
  rm -rf "$SOCKET_DIR"
}
trap cleanup EXIT

if ! getent group strata >/dev/null; then
  groupadd --system strata
fi
ip netns delete "$GW_NS" >/dev/null 2>&1 || true
ip netns delete "$UP_NS" >/dev/null 2>&1 || true
rm -rf "$SOCKET_DIR"
mkdir -p "$SOCKET_DIR"
chmod 0750 "$SOCKET_DIR"

ip netns add "$GW_NS"
ip netns add "$UP_NS"
OLD_FORWARD="$(ip netns exec "$GW_NS" sysctl -n net.ipv4.ip_forward)"
ip link add "$UPLINK" type veth peer name "$PEER"
ip link set "$UPLINK" netns "$GW_NS"
ip link set "$PEER" netns "$UP_NS"
ip -n "$GW_NS" link set lo up
ip -n "$UP_NS" link set lo up
ip -n "$GW_NS" addr add 198.51.100.1/24 dev "$UPLINK"
ip -n "$GW_NS" link set "$UPLINK" up
ip -n "$UP_NS" addr add 198.51.100.2/24 dev "$PEER"
ip -n "$UP_NS" link set "$PEER" up
ip -n "$UP_NS" route add default via 198.51.100.1

ip netns exec "$UP_NS" python3 -u -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("198.51.100.2",9999))
while True:
 data,peer=s.recvfrom(4096)
 print("received",peer,data,flush=True)
 s.sendto(b"reply:"+data,peer)
' >/tmp/strata-gateway-upstream.log 2>&1 &
UPSTREAM_PID=$!
sleep 0.3

ip netns exec "$GW_NS" env \
  STRATA_GATEWAY_TUN="$TUN" \
  STRATA_GATEWAY_UPLINK="$UPLINK" \
  STRATA_TUNNEL_POOL_CIDR="10.88.0.0/24" \
  STRATA_GATEWAY_IPV4="10.88.0.1" \
  STRATA_GATEWAY_MTU="1380" \
  STRATA_GATEWAY_STATE_FILE="$STATE_FILE" \
  bash "$ROOT/scripts/gateway/configure-forwarding.sh"

ip netns exec "$GW_NS" env STRATA_GATEWAY_DEBUG=1 \
  "$BINARY" gateway --socket-path "$SOCKET" --tun-name "$TUN" --gateway-ipv4 10.88.0.1 --pool-prefix 24 --mtu 1380 \
  >/tmp/strata-gateway-sidecar.log 2>&1 &
GATEWAY_PID=$!

for _ in $(seq 1 100); do
  if [[ -S "$SOCKET" ]]; then break; fi
  if ! kill -0 "$GATEWAY_PID" >/dev/null 2>&1; then
    cat /tmp/strata-gateway-sidecar.log >&2
    exit 1
  fi
  sleep 0.05
done
if [[ ! -S "$SOCKET" ]]; then
  cat /tmp/strata-gateway-sidecar.log >&2
  echo "gateway IPC socket did not appear" >&2
  exit 1
fi

ip netns exec "$GW_NS" env STRATA_GATEWAY_SOCKET="$SOCKET" node tests/gateway-netns-client.ts
