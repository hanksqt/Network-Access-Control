#!/usr/bin/env bash
# Default port states, DHCP and reachability once the lab is up (phase 9). Prints PASS.
set -euo pipefail

API=${API:-http://172.20.25.11:9200}
LIMIT=${LIMIT:-90}

SESSIONS_OK='
import json, sys
s = {x["port"]: x for x in json.load(sys.stdin)}
want = {
    "eth1": {"state": "authorized", "method": "dot1x", "vlan": 20},
    "eth2": {"state": "authorized", "method": "dot1x", "vlan": 20},
    "eth3": {"state": "authorized", "method": "mab", "vlan": 40, "acl": "IOT"},
    "eth4": {"state": "authorized", "method": "guest", "vlan": 30},
}
bad = [p for p, w in want.items() if any(s.get(p, {}).get(k) != v for k, v in w.items())]
if s.get("eth5", {}).get("state") == "authorized":
    bad.append("eth5")
if bad:
    sys.exit("waiting for " + ", ".join(bad))
for p, w in want.items():
    print("PASS  " + p + " " + " ".join(str(v) for v in w.values()))
print("PASS  eth5 not authorized (" + s["eth5"]["state"] + ")")
'

fail() {
  echo "FAIL  $*" >&2
  curl -s "$API/sessions" >&2 || true
  exit 1
}

deadline=$((SECONDS + LIMIT))
until out=$(curl -sf --max-time 3 "$API/sessions" | python3 -c "$SESSIONS_OK" 2>&1); do
  ((SECONDS < deadline)) || fail "port states after ${LIMIT} s: $out"
  sleep 2
done
echo "$out"

deadline=$((SECONDS + 40))
until ip=$(docker exec clab-nac-h1 ip -4 -o addr show dev eth1 | awk '{print $4}' | grep '^10\.80\.20\.'); do
  ((SECONDS < deadline)) || fail "h1 has no 10.80.20.x address"
  sleep 2
done
echo "PASS  h1 has $ip"

code=$(docker exec clab-nac-h1 curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://10.80.100.20/ || true)
[[ "$code" == 200 ]] || fail "h1 to http://10.80.100.20/ gave '$code'"
echo "PASS  h1 gets HTTP 200 from 10.80.100.20"

servers=$(curl -sf "$API/servers") || fail "no /servers"
python3 -c 'import json, sys; s = json.load(sys.stdin); sys.exit(not all(x["alive"] for x in s))' <<<"$servers" \
  || fail "RADIUS servers: $servers"
echo "PASS  both RADIUS servers alive"
echo PASS
