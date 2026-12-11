# shellcheck shell=bash
# Sourced by every node start script (PROJECT_SPEC.md 2.12.3).

log() { echo "[$(date +%T)] $*"; }

# wait_ifaces <if>...: wait up to 60 s for Containerlab to plug the links in.
wait_ifaces() {
  local i
  for _ in $(seq 120); do
    for i in "$@"; do [[ -e "/sys/class/net/$i" ]] || { sleep 0.5; continue 2; }; done
    return 0
  done
  for i in "$@"; do
    [[ -e "/sys/class/net/$i" ]] || { log "interface $i never appeared"; return 1; }
  done
}

# Remove Docker's default route via eth0, so the data plane can't route around the lab (W42).
del_default() {
  if ip route show default | grep -q 'dev eth0'; then
    ip route del default dev eth0
  fi
}

ready() { touch /tmp/ready; log "ready"; }
