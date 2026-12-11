#!/usr/bin/env bash
# inet: "the internet", one web server on 203.0.113.10.
set -euo pipefail
source /lab/common.sh

wait_ifaces eth1
del_default
ip addr add 203.0.113.10/24 dev eth1
ip link set eth1 up
ip route add default via 203.0.113.1 dev eth1
mkdir -p /srv/www
echo "www.internet.test on 203.0.113.10" > /srv/www/index.html
python3 -m http.server 80 --bind 203.0.113.10 --directory /srv/www >/var/log/http-www.log 2>&1 &
ready
sleep infinity
