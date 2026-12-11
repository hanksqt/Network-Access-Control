#!/usr/bin/env bash
# Endpoint (h1 to h5). Env: LAB_MAC, LAB_CONF (supplicant config name, or none).
set -euo pipefail
source /lab/common.sh
: "${LAB_MAC:?}" "${LAB_CONF:=none}"

wait_ifaces eth1
del_default

# The MAC changes with the link down, before the switch can learn the random one (W9).
ip link set eth1 down
ip link set eth1 address "$LAB_MAC"

# eth0 is for the lab host only, so it can't be used to walk around the NAC (W42).
nft -f - <<'NFT'
table inet mgmtguard {
	chain input {
		type filter hook input priority 0; policy accept;
		iifname "eth0" ip saddr != 172.20.25.1 drop
	}
	chain output {
		type filter hook output priority 0; policy accept;
		oifname "eth0" ip daddr != 172.20.25.1 drop
	}
}
NFT

ip link set eth1 up
udhcpc -f -i eth1 -t 3 -T 3 -A 5 -s /lab/bin/udhcpc.sh -p /run/udhcpc.pid >/var/log/udhcpc.log 2>&1 &
bash /lab/bin/linkwatch.sh >/var/log/linkwatch.log 2>&1 &
bash /lab/bin/authwatch.sh >/var/log/authwatch.log 2>&1 &
if [[ "$LAB_CONF" != none ]]; then
  bash /lab/bin/supplicant.sh "$LAB_CONF"
fi
ready
sleep infinity
