#!/usr/bin/env bash
# wait_lab.sh <seconds>: wait until all 13 lab nodes have touched /tmp/ready. Prints PASS.
set -euo pipefail

LIMIT=${1:-240}
NODES=(core sw1 dcsw radius1 radius2 srv secops inet h1 h2 h3 h4 h5)
deadline=$((SECONDS + LIMIT))
while true; do
  missing=()
  for node in "${NODES[@]}"; do
    docker exec "clab-nac-$node" test -e /tmp/ready 2>/dev/null || missing+=("$node")
  done
  if [[ ${#missing[@]} -eq 0 ]]; then
    echo PASS
    exit 0
  fi
  if ((SECONDS >= deadline)); then
    echo "FAIL  not ready after ${LIMIT} s: ${missing[*]}" >&2
    for node in "${missing[@]}"; do
      echo "== docker logs clab-nac-$node" >&2
      docker logs --tail 30 "clab-nac-$node" >&2 || true
    done
    exit 1
  fi
  sleep 2
done
