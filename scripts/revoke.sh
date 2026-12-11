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
echo "Revoked $CN. A device that is already connected keeps its access until it re-authenticates:"
echo "send CoA reauthenticate (nac coa --command reauthenticate) to kick it now (W15)."
