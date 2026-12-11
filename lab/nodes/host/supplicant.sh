#!/usr/bin/env bash
# supplicant.sh <config>|none: restart wpa_supplicant on eth1 with /lab/conf/<config>.conf.
set -euo pipefail
conf=${1:?usage: supplicant.sh <config>|none}

# Not pgrep: it counts zombies, and PID 1 may not have reaped the old one yet.
# shellcheck disable=SC2009
running() { ps -C wpa_supplicant -o stat= 2>/dev/null | grep -qv '^Z'; }

pkill -x wpa_cli || true
if running; then
  # Logoff first, so the switch clears the session and sends Stop at once.
  wpa_cli -i eth1 logoff >/dev/null 2>&1 || true
  wpa_cli -i eth1 terminate >/dev/null 2>&1 || pkill -x wpa_supplicant || true
  for _ in $(seq 50); do running || break; sleep 0.1; done
  if running; then pkill -9 -x wpa_supplicant || true; fi
fi
rm -f /run/wpa_supplicant/eth1
[[ "$conf" == none ]] && exit 0

if [[ ! "$conf" =~ ^[A-Za-z0-9._-]+$ || ! -f "/lab/conf/$conf.conf" ]]; then
  echo "supplicant.sh: no config /lab/conf/$conf.conf" >&2
  exit 2
fi
install -m 0600 "/lab/conf/$conf.conf" /run/wpa.conf
wpa_supplicant -B -D wired -i eth1 -c /run/wpa.conf -f /var/log/wpa_supplicant.log
wpa_cli -i eth1 -a /lab/bin/on-auth.sh -B
