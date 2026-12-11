#!/usr/bin/env bash
# RADIUS node: FreeRADIUS 3.2.5 with the lab overlay, rendered policy and staged certificates.
# Env: LAB_NAME (radius1, radius2: names the event log), LAB_ADDR (address on eth1).
set -euo pipefail
source /lab/common.sh

RADDB=/etc/freeradius/3.0
: "${LAB_NAME:?}" "${LAB_ADDR:?}"
[[ "$LAB_ADDR" == */* ]] || LAB_ADDR="$LAB_ADDR/24"

wait_ifaces eth1
del_default
ip addr add "$LAB_ADDR" dev eth1
ip link set eth1 up
ip route add default via 10.80.100.1 dev eth1

# Overlay: replace Ubuntu's EAP config and sites, add the lab modules (W17).
install -m 0640 -g freerad /lab/raddb/mods-available/eap /lab/raddb/mods-available/nac "$RADDB/mods-available/"
install -m 0640 -g freerad /lab/raddb/sites-available/default /lab/raddb/sites-available/inner-tunnel \
  /lab/raddb/sites-available/check-eap-tls "$RADDB/sites-available/"
ln -sfn ../mods-available/nac "$RADDB/mods-enabled/nac"
ln -sfn ../sites-available/check-eap-tls "$RADDB/sites-enabled/check-eap-tls"

# Rendered policy (`nac render`).
install -m 0640 -g freerad /lab/gen/clients.conf "$RADDB/clients.conf"
install -m 0640 -g freerad /lab/gen/users "$RADDB/mods-config/files/authorize"
install -m 0640 -g freerad /lab/gen/authorized_macs "$RADDB/mods-config/files/authorized_macs"
install -m 0640 -g freerad /lab/gen/policy.d/nac "$RADDB/policy.d/nac"

# Certificates. ca/ holds the CA and a link to the bind-mounted CRL, so scripts/crl.sh updates
# it in place: ca_path_reload_interval picks it up within 300 s, revoke.sh restarts at once (W15, W16).
install -d -m 0750 -g freerad "$RADDB/certs/nac" "$RADDB/certs/nac/ca"
install -m 0640 -g freerad /lab/pki/radius.nac.test.crt "$RADDB/certs/nac/server.crt"
install -m 0640 -g freerad /lab/pki/radius.nac.test.key "$RADDB/certs/nac/server.key"
install -m 0644 /lab/pki/nac-ca.crt "$RADDB/certs/nac/ca.crt"
install -m 0644 /lab/pki/nac-ca.crt "$RADDB/certs/nac/ca/nac-ca.crt"
ln -sfn /lab/pki/nac-ca.crl.pem "$RADDB/certs/nac/ca/nac-ca.crl.pem"
openssl rehash "$RADDB/certs/nac/ca"

if ! freeradius -XC >/tmp/radius-check.log 2>&1; then
  log "freeradius -XC failed:"
  tail -40 /tmp/radius-check.log
  exit 1
fi
log "freeradius -XC ok"
ready

# Supervisor: keeps the container (and its links) up while FreeRADIUS is stopped (W40).
while true; do
  if [[ -e /tmp/radius.disabled ]]; then
    sleep 1
    continue
  fi
  log "starting freeradius"
  freeradius -f -l stdout || log "freeradius exited with $?"
  sleep 1
done
