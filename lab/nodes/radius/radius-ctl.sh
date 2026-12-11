#!/usr/bin/env bash
# radius-ctl.sh stop|start: stop or start FreeRADIUS without stopping the container (W40).
set -euo pipefail

RADDB=/etc/freeradius/3.0
running() { pgrep -x freeradius >/dev/null; }

# Status-Server to ourselves with the localhost client's secret: true once FreeRADIUS answers.
answers() {
  local secret
  secret=$(sed -n '/^client localhost {/,/^}/s/^[[:space:]]*secret = "\(.*\)"$/\1/p' "$RADDB/clients.conf")
  echo "Message-Authenticator = 0x00" | radclient -q -t 1 -r 1 127.0.0.1:1812 status "$secret" >/dev/null 2>&1
}

case "${1:-}" in
  stop)
    touch /tmp/radius.disabled
    pkill -x freeradius || true
    for _ in $(seq 50); do running || { echo "freeradius stopped"; exit 0; }; sleep 0.2; done
    echo "freeradius did not stop" >&2
    exit 1
    ;;
  start)
    rm -f /tmp/radius.disabled
    for _ in $(seq 60); do answers && { echo "freeradius answering"; exit 0; }; sleep 0.5; done
    echo "freeradius not answering after 30 s" >&2
    exit 1
    ;;
  *)
    echo "usage: $0 stop|start" >&2
    exit 2
    ;;
esac
