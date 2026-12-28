#!/usr/bin/env bash
set -euo pipefail
TUN_IFACE="${STRATA_GATEWAY_TUN:-strata-gw0}"
nft delete table inet strata_gateway 2>/dev/null || true
if ip link show dev "$TUN_IFACE" >/dev/null 2>&1; then
  ip link delete dev "$TUN_IFACE" 2>/dev/null || true
fi
