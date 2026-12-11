#!/usr/bin/env bash
# Get a lease for the VLAN the port is in now, without dropping an address that is still good (W25).
# 1. Renew (udhcpc USR1). In the same VLAN the server ACKs and the address never goes away, which
#    matters on every reauthentication; every session ACL allows DHCP. After a VLAN change the old
#    server can't answer (or the new one NAKs and udhcpc starts over by itself).
# 2. No new lease within 2 s: release (USR2) and start over (USR1).
# One authentication can trigger this twice at once (authwatch.sh and on-auth.sh): the second call is skipped.
exec 9>/run/dhcp-restart.lock
flock -n 9 || exit 0
pid=$(cat /run/udhcpc.pid 2>/dev/null) || exit 0
[[ -n "$pid" ]] || exit 0

sleep 0.5  # nacd applies the new VLAN right after it sends EAP-Success
before=$(cat /run/udhcpc.lease 2>/dev/null)
kill -USR1 "$pid" 2>/dev/null || exit 0
for _ in $(seq 20); do
  sleep 0.1
  [[ "$(cat /run/udhcpc.lease 2>/dev/null)" != "$before" ]] && exit 0
done
kill -USR2 "$pid" 2>/dev/null || exit 0
sleep 0.2
kill -USR1 "$pid" 2>/dev/null || true
