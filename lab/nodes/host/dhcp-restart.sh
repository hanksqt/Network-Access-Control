#!/usr/bin/env bash
# Release and renew the DHCP lease (udhcpc: USR2 releases, USR1 renews). One authentication can
# trigger this twice at once (authwatch.sh and on-auth.sh): the second call is skipped.
exec 9>/run/dhcp-restart.lock
flock -n 9 || exit 0
pid=$(cat /run/udhcpc.pid 2>/dev/null) || exit 0
[[ -n "$pid" ]] || exit 0
kill -USR2 "$pid" 2>/dev/null || exit 0
sleep 0.2
kill -USR1 "$pid" 2>/dev/null || true
