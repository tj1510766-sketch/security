#!/usr/bin/env bash
# Simulated VPN devices for testing SecBox end to end.
# Each device lives in its own network namespace, reaches the server's PUBLIC
# endpoint (UDP 443) over a veth link, and sends all traffic through WireGuard,
# exactly like a phone with the official WireGuard app.
#   up   : create devices testa + testb
#   down : remove namespaces and the temporary firewall rule
set -euo pipefail
. /etc/secbox/secbox.env
EP_IP="$SERVER_ENDPOINT"
SRV_PUB=$(cat /etc/wireguard/server.pub)

conf_val() { grep -m1 "^$2 = " "/etc/secbox/clients/$1.conf" | cut -d' ' -f3-; }

up_dev() { # name idx
  local n=$1 i=$2 ns="sbx-$1" h="v$1h" c="v$1c"
  local hip="198.18.$i.1" cip="198.18.$i.2"
  local addr4 addr6; addr4=$(conf_val "$n" Address | cut -d, -f1 | tr -d ' '); addr6=$(conf_val "$n" Address | cut -d, -f2 | tr -d ' ')
  ip netns del "$ns" 2>/dev/null || true; ip link del "$h" 2>/dev/null || true   # leftovers from an earlier run
  ip netns add "$ns"
  ip link add "$h" type veth peer name "$c"
  ip link set "$c" netns "$ns"
  ip addr add "$hip/30" dev "$h"; ip link set "$h" up
  ip -n "$ns" addr add "$cip/30" dev "$c"; ip -n "$ns" link set "$c" up; ip -n "$ns" link set lo up
  ip -n "$ns" link add wg0 type wireguard
  conf_val "$n" PrivateKey   >"/etc/wireguard/sbx-$n.key"
  conf_val "$n" PresharedKey >"/etc/wireguard/sbx-$n.psk"
  chmod 600 "/etc/wireguard/sbx-$n.key" "/etc/wireguard/sbx-$n.psk"
  ip netns exec "$ns" wg set wg0 private-key "/etc/wireguard/sbx-$n.key" \
    peer "$SRV_PUB" preshared-key "/etc/wireguard/sbx-$n.psk" endpoint "$EP_IP:$WG_PORT" \
    allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 25
  ip -n "$ns" addr add "$addr4" dev wg0
  ip -n "$ns" -6 addr add "$addr6" dev wg0 nodad
  ip -n "$ns" link set mtu 1420 up dev wg0
  ip -n "$ns" route add "$EP_IP/32" via "$hip" dev "$c"   # tunnel packets -> server public IP
  ip -n "$ns" route add default dev wg0                   # everything else -> through the VPN
  ip -n "$ns" -6 route add default dev wg0                # IPv6 too (like the app's ::/0)
  mkdir -p "/etc/netns/$ns"; echo "nameserver ${WG_NET4_PREFIX}.1" >"/etc/netns/$ns/resolv.conf"
}

case ${1:-} in
  up)
    # The real firewall only accepts the VPN port on the internet interface; allow it
    # on the two test links too (temporary; 'down' or 'secbox firewall' removes it).
    nft insert rule inet secbox input iifname '{ "vtestah", "vtestbh" }' udp dport "$WG_PORT" accept comment '"secbox-test-harness"'
    up_dev testa 1; up_dev testb 2
    echo "harness up" ;;
  down)
    for n in testa testb; do ip netns del "sbx-$n" 2>/dev/null || true; ip link del "v${n}h" 2>/dev/null || true; rm -rf "/etc/netns/sbx-$n" "/etc/wireguard/sbx-$n.key" "/etc/wireguard/sbx-$n.psk"; done
    secbox firewall --quiet
    echo "harness down" ;;
  *) echo "usage: $0 up|down"; exit 1 ;;
esac
