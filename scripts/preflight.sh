#!/usr/bin/env bash
# Preflight: tools and kernel features the lab needs (PROJECT_SPEC.md phase 0).
# Uses sudo for modprobe and nft. Last line is PASS on success.
set -euo pipefail

fail() { echo "FAIL  $*" >&2; exit 1; }
ok() { echo "ok    $*"; }

[[ "$(uname -s)" == "Linux" ]] || fail "not running on Linux ($(uname -s))"
ok "Linux"

docker info >/dev/null 2>&1 || fail "'docker info' failed: is Docker running, and are you in the docker group?"
ok "docker info"

for tool in containerlab openssl python3 nft; do
  command -v "$tool" >/dev/null 2>&1 || fail "'$tool' not found on PATH"
done
ok "containerlab, openssl, python3, nft present"

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' \
  || fail "python3 is $(python3 -V 2>&1), need 3.12 or newer"
ok "$(python3 -V)"

# W3: these are modules on the WSL kernel and containers can't load them.
sudo modprobe -a bridge 8021q nf_conntrack nft_ct \
  || fail "modprobe failed: run 'wsl --update' and 'wsl --shutdown' from Windows, then retry"
ok "modules bridge 8021q nf_conntrack nft_ct loaded"

# W1: the switch filters per port with netdev ingress chains. Without them the design doesn't work.
# The ';' after the chain's closing brace is required by the nft grammar on one line.
if ! echo 'table netdev preflight { chain c { type filter hook ingress device "lo" priority 0; }; }' \
    | sudo nft -c -f -; then
  fail "nftables netdev family rejected (W1): the switch design depends on it, stop here"
fi
ok "nftables netdev ingress chains"

# The bridge family is missing on WSL2 and present on CI runners. Never depend on it.
if echo 'table bridge preflight { chain c { type filter hook forward priority 0; }; }' \
    | sudo nft -c -f - 2>/dev/null; then
  echo "note  nftables bridge family works on this kernel (CI runner?). The lab must not use it (W1)"
fi

echo "kernel        $(uname -r)"
echo "containerlab  $(containerlab version 2>/dev/null | awk '/version:/ {print $2; exit}')"
echo PASS
