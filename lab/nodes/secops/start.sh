#!/usr/bin/env bash
# secops: User-ID daemon, mock PAN-OS API, quarantine playbook, CoA source and RADIUS self-test client.
set -euo pipefail
source /lab/common.sh

wait_ifaces eth1
del_default
ip addr add 10.80.100.40/24 dev eth1
ip link set eth1 up
ip route add default via 10.80.100.1 dev eth1

# useridd tails both servers' event logs; playbook sends CoA to nacd (10.80.10.2:3799) from 10.80.100.40.
nac mockpan --key-file /lab/secrets/panos_api --port 8081 >/var/log/mockpan.log 2>&1 &
nac useridd --logs /lab/events/radius1.log /lab/events/radius2.log --firewall http://127.0.0.1:8081/api/ \
  --key-file /lab/secrets/panos_api --port 8080 >/var/log/useridd.log 2>&1 &
nac playbook --port 8082 --useridd http://127.0.0.1:8080 --coa-port 3799 --coa-secret-file /lab/secrets/coa_secops \
  --quarantine /lab/live/quarantine --incidents /lab/live/incidents >/var/log/playbook.log 2>&1 &

ready
# bash stays PID 1 (it reaps exited services); the node stays up if a service dies (W40).
sleep infinity
