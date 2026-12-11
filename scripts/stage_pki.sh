#!/usr/bin/env bash
# Stage the PKI into $BUILD_DIR/pki (default build/pki) so each node mounts only what it needs
# (PROJECT_SPEC.md 2.12.2 and 2.10 item 7).
set -euo pipefail
cd "$(dirname "$0")/.."

PKI_OUT=$(realpath -m "${PKI_OUT:-pki/out}")
STAGE=$(realpath -m "${BUILD_DIR:-build}")/pki
[[ -f "$PKI_OUT/nac-ca.crt" ]] || { echo "no PKI in $PKI_OUT: run scripts/build_pki.sh" >&2; exit 1; }

rm -rf "$STAGE"
mkdir -p "$STAGE"/{radius,tester} "$STAGE"/hosts/{h1,h2,h3,h4,h5}

put() {  # put <dir> <cn>...: certificate and key of each cn
  local dir=$1 cn
  shift
  for cn in "$@"; do
    cp "$PKI_OUT/certs/$cn.crt" "$PKI_OUT/private/$cn.key" "$STAGE/$dir/"
  done
}

cp "$PKI_OUT/nac-ca.crt" "$PKI_OUT/nac-ca.crl.pem" "$STAGE/radius/"
put radius radius.nac.test

for h in h1 h2 h5; do cp "$PKI_OUT/nac-ca.crt" "$STAGE/hosts/$h/"; done
put hosts/h1 laptop1.corp.nac.test
put hosts/h5 laptop2.corp.nac.test laptop3.corp.nac.test laptop4.corp.nac.test laptop5.corp.nac.test \
  rogue.corp.nac.test cam1.iot.nac.test

cp "$PKI_OUT/nac-ca.crt" "$STAGE/tester/"
put tester laptop1.corp.nac.test laptop2.corp.nac.test laptop3.corp.nac.test laptop4.corp.nac.test \
  rogue.corp.nac.test

chmod -R go-rwx "$STAGE"
# FreeRADIUS runs as freerad and reads the CRL through a link into this bind mount (W16): the CA
# and CRL are public, so make just those readable. The server key stays 0600.
chmod 755 "$STAGE/radius"
chmod 644 "$STAGE/radius/nac-ca.crt" "$STAGE/radius/nac-ca.crl.pem"
echo "PKI staged in $STAGE"
