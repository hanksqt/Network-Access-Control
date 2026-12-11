#!/usr/bin/env bash
# Wipe and rebuild the lab PKI in $PKI_OUT (default pki/out): the NAC Lab CA, the RADIUS server
# certificate, the device certificates for every EAP-TLS outcome, a Rogue CA, and the CRL.
set -euo pipefail
cd "$(dirname "$0")/.."

PKI_OUT=$(realpath -m "${PKI_OUT:-pki/out}")
CNF=$PWD/pki/openssl/ca.cnf
export PKI_OUT SAN="DNS:unused.nac.test"

rm -rf "$PKI_OUT"
mkdir -p "$PKI_OUT"/{certs,private,newcerts,csr}
chmod 700 "$PKI_OUT/private"
: >"$PKI_OUT/index.txt"
echo 1000 >"$PKI_OUT/serial"
echo 1000 >"$PKI_OUT/crlnumber"

newkey() {  # newkey <path>: EC P-256 private key, mode 0600
  (umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null)
}

# issue <cn> <extension section> [startdate enddate]: key, CSR, certificate signed by the NAC Lab CA.
issue() {
  local cn=$1 ext=$2 dates=()
  if [[ $# -eq 4 ]]; then dates=(-startdate "$3" -enddate "$4"); fi
  newkey "$PKI_OUT/private/$cn.key"
  openssl req -new -config "$CNF" -key "$PKI_OUT/private/$cn.key" -subj "/CN=$cn" -out "$PKI_OUT/csr/$cn.csr"
  openssl ca -batch -notext -config "$CNF" -extensions "$ext" "${dates[@]}" \
    -in "$PKI_OUT/csr/$cn.csr" -out "$PKI_OUT/certs/$cn.crt" 2>/dev/null
}

# NAC Lab CA, valid 2025 to 2035. `openssl ca -selfsign` sets fixed dates on OpenSSL 3.0 too.
newkey "$PKI_OUT/private/nac-ca.key"
openssl req -new -config "$CNF" -key "$PKI_OUT/private/nac-ca.key" -subj "/CN=NAC Lab CA" -out "$PKI_OUT/csr/nac-ca.csr"
openssl ca -batch -notext -selfsign -config "$CNF" -keyfile "$PKI_OUT/private/nac-ca.key" -extensions ext_root \
  -startdate 20250101000000Z -enddate 20350101000000Z -in "$PKI_OUT/csr/nac-ca.csr" -out "$PKI_OUT/nac-ca.crt" 2>/dev/null

SAN="DNS:radius.nac.test" issue radius.nac.test ext_server
for n in 1 2 5; do issue "laptop$n.corp.nac.test" ext_client; done
issue laptop3.corp.nac.test ext_client 20240101000000Z 20250101000000Z   # expired
issue laptop4.corp.nac.test ext_wrong_eku                               # serverAuth only
issue cam1.iot.nac.test ext_client

# A Rogue CA the RADIUS servers don't trust, and a corp-looking device certificate it signed.
newkey "$PKI_OUT/private/rogue-ca.key"
openssl req -x509 -new -config "$CNF" -key "$PKI_OUT/private/rogue-ca.key" -subj "/CN=Rogue CA" -days 3650 \
  -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$PKI_OUT/rogue-ca.crt"
newkey "$PKI_OUT/private/rogue.corp.nac.test.key"
openssl req -new -config "$CNF" -key "$PKI_OUT/private/rogue.corp.nac.test.key" -subj "/CN=rogue.corp.nac.test" \
  -out "$PKI_OUT/csr/rogue.corp.nac.test.csr"
openssl x509 -req -in "$PKI_OUT/csr/rogue.corp.nac.test.csr" -CA "$PKI_OUT/rogue-ca.crt" \
  -CAkey "$PKI_OUT/private/rogue-ca.key" -set_serial "0x$(openssl rand -hex 8)" -days 825 -sha256 \
  -extfile "$CNF" -extensions ext_client -out "$PKI_OUT/certs/rogue.corp.nac.test.crt" 2>/dev/null

# Revoke laptop2 and publish the CRL.
openssl ca -config "$CNF" -revoke "$PKI_OUT/certs/laptop2.corp.nac.test.crt" 2>/dev/null
openssl ca -config "$CNF" -gencrl -out "$PKI_OUT/nac-ca.crl.pem" 2>/dev/null

chmod 600 "$PKI_OUT"/private/*.key
echo "PKI built in $PKI_OUT: $(find "$PKI_OUT/certs" -name '*.crt' | wc -l) certificates, laptop2 revoked"
