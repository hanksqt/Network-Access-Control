#!/usr/bin/env bash
# dcsw: the server LAN, a plain bridge with no VLANs, no address and no NAC.
set -euo pipefail
source /lab/common.sh

PORTS=(eth1 eth2 eth3 eth4 eth5)
wait_ifaces "${PORTS[@]}"
del_default
ip link add br0 type bridge stp_state 0
for port in "${PORTS[@]}"; do
  ip link set "$port" master br0
  ip link set "$port" up
done
ip link set br0 up
ready
sleep infinity
