#!/bin/sh
# Subnet routing tests against real iptables, routes and WireGuard. Everything
# happens in throwaway network namespaces; the host's own network is untouched.
#   sudo ./scripts/test-subnets.sh
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
for tool in ip wg iptables ip6tables ping sysctl; do
  command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
done
cd "$(dirname "$0")/.."
P=nkgt$$
NAS=$P-nas CLIENT=$P-cli LAN=$P-lan
WORK=$(mktemp -d)
WGPIDS=
cleanup() {
  for pid in $WGPIDS; do kill "$pid" 2>/dev/null || true; done
  for n in "$NAS" "$CLIENT" "$LAN" "$P-a" "$P-b"; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

GO=${GO:-go}
"$GO" test -c -o "$WORK/wg.test" ./pkg/wireguard
NKG_SUBNET_TEST_HOST_NET=$(readlink /proc/self/ns/net)
export NKG_SUBNET_TEST_HOST_NET
in_ns() { n=$1; shift; ip netns exec "$n" "$@"; }
run_test() { # namespace, test name; a skipped test is a failure here
  in_ns "$1" "$WORK/wg.test" -test.run "^$2\$" -test.v >"$WORK/$2.log" 2>&1 || { cat "$WORK/$2.log"; exit 1; }
  if ! grep -q "^--- PASS: $2" "$WORK/$2.log"; then cat "$WORK/$2.log"; exit 1; fi
  echo "ok   $2 $3"
}

ip netns add "$P-a"; ip netns add "$P-b"
run_test "$P-a" TestLiveForwardingRepair "firewall repair"
run_test "$P-b" TestLiveClientRoutesYieldToTheLAN "client routes"

# client --- WireGuard --- NAS --- LAN host
for n in "$NAS" "$CLIENT" "$LAN"; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add wan0 netns "$CLIENT" type veth peer name wan0 netns "$NAS"
ip link add lan0 netns "$LAN" type veth peer name lan0 netns "$NAS"
ip -n "$CLIENT" addr add 172.31.0.2/24 dev wan0
ip -n "$NAS" addr add 172.31.0.1/24 dev wan0
ip -n "$NAS" addr add 192.168.177.1/24 dev lan0
ip -n "$LAN" addr add 192.168.177.2/24 dev lan0
ip -n "$LAN" addr add 192.168.177.3/24 dev lan0
ip -n "$CLIENT" link set wan0 up; ip -n "$NAS" link set wan0 up
ip -n "$NAS" link set lan0 up; ip -n "$LAN" link set lan0 up
in_ns "$NAS" sysctl -qw net.ipv4.ip_forward=1

add_tunnel() {
  if ip -n "$1" link add nkgtest type wireguard 2>/dev/null; then return; fi
  # No kernel module: use the reference userspace implementation.
  [ -x "$WORK/wireguard-go" ] || "$GO" build -o "$WORK/wireguard-go" golang.zx2c4.com/wireguard
  # Its control socket is keyed by name, so each side gets a private /var/run.
  mkdir -p "$WORK/run-$1"
  ip netns exec "$1" unshare -m sh -c 'mount --bind "$1" /var/run; exec "$2" -f nkgtest' sh "$WORK/run-$1" "$WORK/wireguard-go" >"$WORK/$1.log" 2>&1 &
  WGPIDS="$WGPIDS $!"
  i=0
  until ip -n "$1" link show nkgtest >/dev/null 2>&1 && [ -S "$WORK/run-$1/wireguard/nkgtest.sock" ]; do
    i=$((i + 1)); [ $i -lt 50 ] || { cat "$WORK/$1.log"; exit 1; }
    sleep 0.1
  done
}
wg_in() { # run wg where the control socket of that side is visible
  n=$1; shift
  if [ -d "$WORK/run-$n" ]; then
    ip netns exec "$n" unshare -m sh -c 'mount --bind "$1" /var/run; shift; exec "$@"' sh "$WORK/run-$n" "$@"
  else
    ip netns exec "$n" "$@"
  fi
}
(umask 077; wg genkey >"$WORK/nas.key"; wg genkey >"$WORK/client.key")
# Keys travel through pipes, as in the product: the AppArmor profile that newer
# Ubuntu releases ship for wg denies reading files under /tmp.
NAS_KEY=$(cat "$WORK/nas.key" | wg pubkey)
NKG_TEST_CLIENT_KEY=$(cat "$WORK/client.key" | wg pubkey)
export NKG_TEST_CLIENT_KEY
add_tunnel "$NAS"; add_tunnel "$CLIENT"
cat "$WORK/nas.key" | wg_in "$NAS" wg set nkgtest private-key /dev/stdin listen-port 51899 peer "$NKG_TEST_CLIENT_KEY" allowed-ips 10.88.1.2/32
cat "$WORK/client.key" | wg_in "$CLIENT" wg set nkgtest private-key /dev/stdin peer "$NAS_KEY" endpoint 172.31.0.1:51899 allowed-ips 10.88.1.1/32,192.168.177.0/24
ip -n "$NAS" addr add 10.88.1.1/16 dev nkgtest; ip -n "$CLIENT" addr add 10.88.1.2/16 dev nkgtest
ip -n "$NAS" link set nkgtest up; ip -n "$CLIENT" link set nkgtest up
ip -n "$CLIENT" route add 192.168.177.0/24 dev nkgtest

policy() {
  NKG_SUBNET_TEST_POLICY=$1 wg_in "$NAS" "$WORK/wg.test" -test.run '^TestLiveSubnetGatewayPolicy$' -test.v >"$WORK/policy.log" 2>&1 ||
    { cat "$WORK/policy.log"; exit 1; }
}
reach() { in_ns "$CLIENT" ping -c 1 -W 2 "$1" >/dev/null 2>&1; }
yes_() { reach "$1" || { echo "FAIL: $1 unreachable ($2)"; in_ns "$NAS" iptables -S; exit 1; }; echo "ok   $1 reachable: $2"; }
no_() { if reach "$1"; then echo "FAIL: $1 reachable ($2)"; exit 1; fi; echo "ok   $1 blocked: $2"; }

policy enable
yes_ 10.88.1.1 "the NAS itself"
yes_ 192.168.177.2 "shared host"
no_ 192.168.177.3 "host granted to another device only"
policy count
echo "ok   access counters"
policy widen
yes_ 192.168.177.3 "after granting this device the whole network"
policy enable
yes_ 192.168.177.2 "still granted after narrowing"
no_ 192.168.177.3 "after narrowing this device again"
policy disable
yes_ 10.88.1.1 "the NAS after closing the share"
no_ 192.168.177.2 "share closed"
policy cleanup
if in_ns "$NAS" iptables -S | grep -qi 'nkg'; then echo "FAIL: rules left behind"; exit 1; fi
echo "ok   nothing left behind"
echo PASS
