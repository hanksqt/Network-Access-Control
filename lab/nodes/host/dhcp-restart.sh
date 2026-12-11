#!/usr/bin/env bash
# Release and renew the DHCP lease (udhcpc: USR2 releases, USR1 renews).
pid=$(cat /run/udhcpc.pid 2>/dev/null) || exit 0
[[ -n "$pid" ]] || exit 0
kill -USR2 "$pid" 2>/dev/null || exit 0
sleep 0.2
kill -USR1 "$pid" 2>/dev/null || true
