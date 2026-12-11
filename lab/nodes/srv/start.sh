#!/usr/bin/env bash
# srv: the app (10.80.100.20:80), the print server (10.80.100.20:9100) and the portal (10.80.100.30:80).
set -euo pipefail
source /lab/common.sh

wait_ifaces eth1
del_default
ip addr add 10.80.100.20/24 dev eth1
ip addr add 10.80.100.30/24 dev eth1
ip link set eth1 up
ip route add default via 10.80.100.1 dev eth1

serve() {  # serve <name> <address> <port>
  local dir="/srv/$1"
  mkdir -p "$dir"
  echo "$1 on $2:$3" > "$dir/index.html"
  python3 -m http.server "$3" --bind "$2" --directory "$dir" >"/var/log/http-$1.log" 2>&1 &
}
serve app 10.80.100.20 80
serve print 10.80.100.20 9100
serve portal 10.80.100.30 80
ready
sleep infinity
