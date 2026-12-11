#!/usr/bin/env bash
# Phase 6: deploy radius1 + secops, run the RADIUS self-test, destroy (unless --keep). Prints PASS.
set -euo pipefail
cd "$(dirname "$0")/.."

SUDO=${SUDO-sudo}
TOPO=lab/radius-only.clab.yml
KEEP=0
[[ "${1:-}" == "--keep" ]] && KEEP=1

cleanup() {
  if [[ $KEEP -eq 0 ]]; then
    $SUDO containerlab destroy -t "$TOPO" --cleanup >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

$SUDO containerlab deploy -t "$TOPO" --reconfigure

for node in radius1 secops; do
  for _ in $(seq 120); do
    docker exec "clab-nacradius-$node" test -e /tmp/ready 2>/dev/null && break
    sleep 1
  done
  if ! docker exec "clab-nacradius-$node" test -e /tmp/ready 2>/dev/null; then
    echo "FAIL  $node not ready after 120 s" >&2
    docker logs --tail 40 "clab-nacradius-$node" >&2 || true
    exit 1
  fi
done

out=$(mktemp)
docker exec clab-nacradius-secops nac radius-selftest --server 10.80.100.11 --events /lab/events/radius1.log \
  | tee "$out" || true
if ! grep -q '^SELFTEST PASS' "$out"; then
  rm -f "$out"
  echo "FAIL  self-test; radius1 log:" >&2
  docker logs --tail 60 clab-nacradius-radius1 >&2 || true
  exit 1
fi
rm -f "$out"
echo PASS
