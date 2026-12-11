#!/usr/bin/env bash
# sw1: VLAN-aware access switch. nacd decides which VLAN, MAC and ACL each access port gets.
set -euo pipefail
source /lab/common.sh

ACCESS=(eth1 eth2 eth3 eth4 eth5)
UPLINK=eth24
VLANS=(10 20 30 40 50 99)

wait_ifaces "${ACCESS[@]}" "$UPLINK"
del_default

# No default PVID: a port in no VLAN forwards nothing until nacd authorizes it (W5).
ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 stp_state 0
for port in "${ACCESS[@]}"; do
  ip link set "$port" master br0
  ip link set "$port" up
done
ip link set "$UPLINK" master br0
for vid in "${VLANS[@]}"; do bridge vlan add dev "$UPLINK" vid "$vid"; done
ip link set "$UPLINK" up
ip link set br0 up

# Management SVI: br0 itself must be in VLAN 10 (W6). Its address is the NAS IP (W7).
bridge vlan add dev br0 vid 10 self
ip link add link br0 name mgmt10 type vlan id 10
ip addr add 10.80.10.2/24 dev mgmt10
ip link set mgmt10 up
ip route add default via 10.80.10.1 dev mgmt10

# Supervisor: keeps nacd running; `touch /tmp/nacd.disabled` pauses it without stopping the node (W40).
(
  while true; do
    if [[ -e /tmp/nacd.disabled ]]; then sleep 1; continue; fi
    log "starting nacd"
    nac nacd --config /lab/gen/nacd.yaml || log "nacd exited with $?"
    sleep 1
  done
) &

for _ in $(seq 120); do
  curl -sf -o /dev/null http://127.0.0.1:9200/sessions && break
  sleep 0.5
done
ready
sleep infinity
