#!/usr/bin/env bash
# core: router-on-a-stick for the user VLANs, server LAN and "internet" gateway, DHCP and DNS.
set -euo pipefail
source /lab/common.sh

wait_ifaces eth1 eth2 eth3
del_default

ip link set eth1 up
for vid in 10 20 30 40 50 99; do
  ip link add link eth1 name "eth1.$vid" type vlan id "$vid"
  ip addr add "10.80.$vid.1/24" dev "eth1.$vid"
  ip link set "eth1.$vid" up
done
ip addr add 10.80.100.1/24 dev eth2
ip link set eth2 up
ip addr add 203.0.113.1/24 dev eth3
ip link set eth3 up
sysctl -qw net.ipv4.ip_forward=1

nft -f /lab/node/nftables.nft
dnsmasq --conf-file=/lab/node/dnsmasq.conf
ready
sleep infinity
