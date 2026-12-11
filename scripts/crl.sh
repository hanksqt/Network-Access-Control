#!/usr/bin/env bash
# Reissue the CRL (valid 7 days, W14) and overwrite the staged copy in place, keeping its inode:
# the RADIUS nodes reach it through a symlink to the bind-mounted file (W16).
set -euo pipefail
cd "$(dirname "$0")/.."

PKI_OUT=$(realpath -m "${PKI_OUT:-pki/out}")
STAGED=$(realpath -m "${BUILD_DIR:-build}")/pki/radius/nac-ca.crl.pem
export PKI_OUT SAN="DNS:unused.nac.test"

openssl ca -config pki/openssl/ca.cnf -gencrl -out "$PKI_OUT/nac-ca.crl.pem" 2>/dev/null
if [[ -f "$STAGED" ]]; then
  cat "$PKI_OUT/nac-ca.crl.pem" >"$STAGED"
fi
echo "CRL reissued: $(openssl crl -in "$PKI_OUT/nac-ca.crl.pem" -noout -nextupdate)"
