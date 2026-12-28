#!/usr/bin/env bash
set -euo pipefail
TUN_IFACE="${STRATA_GATEWAY_TUN:-strata-gw0}"
STATE_FILE="${STRATA_GATEWAY_STATE_FILE:-/run/strata/gateway-sysctl.state}"
nft delete table inet strata_gateway 2>/dev/null || true
if ip link show dev "$TUN_IFACE" >/dev/null 2>&1; then
  ip link delete dev "$TUN_IFACE" 2>/dev/null || true
fi
if [[ -f "$STATE_FILE" ]]; then
  IP_FORWARD=""
  ALL_FORWARDING=""
  DEFAULT_FORWARDING=""
  UPLINK_FORWARDING=""
  UPLINK_IFACE=""
  while IFS='=' read -r key value; do
    case "$key" in
      IP_FORWARD) IP_FORWARD="$value" ;;
      ALL_FORWARDING) ALL_FORWARDING="$value" ;;
      DEFAULT_FORWARDING) DEFAULT_FORWARDING="$value" ;;
      UPLINK_FORWARDING) UPLINK_FORWARDING="$value" ;;
      UPLINK_IFACE) UPLINK_IFACE="$value" ;;
    esac
  done < "$STATE_FILE"
  [[ -n "$UPLINK_FORWARDING" && -n "$UPLINK_IFACE" ]] && sysctl -w "net.ipv4.conf.$UPLINK_IFACE.forwarding=$UPLINK_FORWARDING" >/dev/null
  [[ -n "$DEFAULT_FORWARDING" ]] && sysctl -w "net.ipv4.conf.default.forwarding=$DEFAULT_FORWARDING" >/dev/null
  [[ -n "$ALL_FORWARDING" ]] && sysctl -w "net.ipv4.conf.all.forwarding=$ALL_FORWARDING" >/dev/null
  [[ -n "$IP_FORWARD" ]] && sysctl -w "net.ipv4.ip_forward=$IP_FORWARD" >/dev/null
  rm -f "$STATE_FILE"
fi
