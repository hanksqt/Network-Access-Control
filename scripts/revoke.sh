#!/usr/bin/env bash
# revoke.sh <cn>: revoke a device certificate and reissue the CRL.
set -euo pipefail
cd "$(dirname "$0")/.."

[[ $# -eq 1 ]] || { echo "usage: $0 <cn>" >&2; exit 2; }
CN=$1
[[ "$CN" =~ ^[a-z0-9.-]+$ ]] || { echo "bad cn: $CN" >&2; exit 2; }
PKI_OUT=$(realpath -m "${PKI_OUT:-pki/out}")
CERT=$PKI_OUT/certs/$CN.crt
[[ -f "$CERT" ]] || { echo "no certificate $CERT" >&2; exit 1; }
export PKI_OUT SAN="DNS:unused.nac.test"

openssl ca -config pki/openssl/ca.cnf -revoke "$CERT" 2>&1 | grep -v '^Using configuration' || true
bash scripts/crl.sh

# FreeRADIUS 3.2.5 re-reads ca_path at most every 300 s (it raises anything lower) and rlm_eap
# ignores HUP, so restart it on each running RADIUS node, one at a time so one always answers (W15).
# A node stopped on purpose (radius-ctl.sh stop) is left alone; it reads the new CRL when started.
if command -v docker >/dev/null 2>&1; then
  for node in radius1 radius2; do
    c=clab-nac-$node
    [[ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" == true ]] || continue
    if docker exec "$c" test -e /tmp/radius.disabled; then
      echo "$node: FreeRADIUS is stopped, it reads the new CRL when started"
      continue
    fi
    docker exec "$c" /lab/bin/radius-ctl.sh stop >/dev/null
    docker exec "$c" /lab/bin/radius-ctl.sh start >/dev/null
    echo "$node: FreeRADIUS restarted with the new CRL"
  done
fi
echo "Revoked $CN. A device that is already connected keeps its access until it re-authenticates:"
echo "send CoA reauthenticate (nac coa --command reauthenticate) to kick it now (W15)."
