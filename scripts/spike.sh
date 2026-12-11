#!/usr/bin/env bash
# Phase 2 data-plane spike: prove the four kernel behaviours nacd depends on, on this kernel.
# Runs against a deployed lab/spike.clab.yml (`make spike` deploys and destroys it).
set -euo pipefail

SW=clab-nacspike-sw
H=clab-nacspike-h

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; exit 1; }
sw() { docker exec "$SW" "$@"; }
h() { docker exec "$H" "$@"; }
# docker exec passes stdin only with -i: use these for heredocs.
sw_in() { docker exec -i "$SW" "$@"; }
h_in() { docker exec -i "$H" "$@"; }
pings() { h ping -c 3 -W 1 10.80.20.1 >/dev/null 2>&1; }

# Prints "seen" and exits 0 once an EAPOL-Start (Ethertype 0x888E, packet type 1) arrives on eth1.
LISTENER='
import socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind(("eth1", 0))
s.settimeout(1)
end = time.time() + 20
while time.time() < end:
    try:
        f = s.recv(2048)
    except TimeoutError:
        continue
    if len(f) >= 16 and f[12:14] == b"\x88\x8e" and f[15] == 1:
        print("seen")
        sys.exit(0)
sys.exit(1)
'

WPA_CONF='ctrl_interface=/run/wpa_supplicant
ap_scan=0
network={
  key_mgmt=IEEE8021X
  eap=MD5
  identity="spike"
  password="spike"
  eapol_flags=0
}'

# Packets counted by the first rule of the spike chain whose line contains $1.
counter_of() {
  sw nft list chain netdev spike p_eth1 | grep -F -- "$1" | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | head -1
}

# Start a listener on sw, (re)start wpa_supplicant on h, and wait for the listener's verdict.
eapol_start_seen() {
  local out pid
  out=$(mktemp)
  sw python3 -c "$LISTENER" >"$out" 2>&1 &
  pid=$!
  sleep 1
  # PID 1 here is `sleep infinity`, which never reaps: a killed wpa_supplicant stays a zombie, so ignore Z.
  # shellcheck disable=SC2016  # expands inside the container
  h sh -c 'pkill -x wpa_supplicant
    for _ in $(seq 50); do ps -C wpa_supplicant -o stat= | grep -qv "^Z" || break; sleep 0.1; done
    wpa_supplicant -B -D wired -i eth1 -c /tmp/spike-wpa.conf'
  if wait "$pid" && grep -q seen "$out"; then rm -f "$out"; return 0; fi
  cat "$out" >&2
  rm -f "$out"
  return 1
}

for node in "$SW" "$H"; do
  for _ in $(seq 30); do docker exec "$node" test -e /sys/class/net/eth1 && break; sleep 1; done
  docker exec "$node" test -e /sys/class/net/eth1 || fail "$node has no eth1"
done

# Switch: VLAN-aware bridge, no default PVID (W5), SVI in VLAN 20.
sw sh -ec '
ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 stp_state 0
ip link set eth1 master br0
ip link set eth1 up
ip link set br0 up
bridge vlan add dev br0 vid 20 self
ip link add link br0 name br0.20 type vlan id 20
ip addr add 10.80.20.1/24 dev br0.20
ip link set br0.20 up
'
h sh -ec '
ip addr add 10.80.20.50/24 dev eth1
ip link set eth1 up
'
h_in sh -c "cat > /tmp/spike-wpa.conf" <<<"$WPA_CONF"
h grep -q eapol_flags=0 /tmp/spike-wpa.conf || fail "could not write the wpa_supplicant config on h"

# 1. EAPOL from wpa_supplicant reaches an AF_PACKET socket on a bridged port (W4).
eapol_start_seen || fail "1 EAPOL-Start from wpa_supplicant never reached AF_PACKET on sw eth1"
pass "1 EAPOL-Start from wpa_supplicant seen by AF_PACKET on a bridged port"

# 2. A port in no VLAN forwards nothing.
if pings; then
  sw bridge -d vlan show >&2
  fail "2 ping works while eth1 is in no VLAN (W5)"
fi
pass "2 port in no VLAN forwards nothing"

# 3. bridge vlan add opens it.
sw bridge vlan add dev eth1 vid 20 pvid untagged
pings || fail "3 ping fails after 'bridge vlan add dev eth1 vid 20 pvid untagged'"
pass "3 bridge vlan add dev eth1 vid 20 pvid untagged opens the port"

# 4. A netdev ingress chain drops data and counts it, EAPOL still passes; deleting the chain reopens.
sw_in nft -f - <<'EOF'
table netdev spike {
  chain p_eth1 {
    type filter hook ingress device "eth1" priority 0; policy accept;
    ether type 0x888e counter accept
    counter drop
  }
}
EOF
if pings; then fail "4 ping works through the netdev drop chain"; fi
drops=$(counter_of ' drop')
[[ "${drops:-0}" -gt 0 ]] || fail "4 drop counter did not move"
eapol_start_seen || fail "4 EAPOL-Start not seen with the netdev chain loaded"
eapol=$(counter_of '0x888e')
[[ "${eapol:-0}" -gt 0 ]] || fail "4 EAPOL accept counter did not move"
sw nft delete table netdev spike
pings || fail "4 ping still fails after deleting the netdev table"
pass "4 netdev chain drops data (${drops} counted), passes EAPOL (${eapol}), reopens when deleted"

echo "SPIKE PASS"
