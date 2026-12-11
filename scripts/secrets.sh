#!/usr/bin/env bash
# Create the lab secrets in build/secrets if missing (PROJECT_SPEC.md 2.12.2): 32 random letters and
# digits each, mode 0600. Existing secrets are kept.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

DIR=${SECRETS_DIR:-build/secrets}
NAMES=(radius_localhost radius_sw1 radius_secops coa_secops panos_api user_alice user_bob user_carol)

mkdir -p "$DIR"
chmod 700 "$DIR"
made=0
for name in "${NAMES[@]}"; do
  [[ -s "$DIR/$name" ]] && continue
  value=$(LC_ALL=C tr -dc 'A-Za-z0-9' < <(head -c 2048 /dev/urandom))
  value=${value:0:32}
  [[ ${#value} -eq 32 ]] || { echo "could not generate $name" >&2; exit 1; }
  printf '%s' "$value" >"$DIR/$name"
  made=$((made + 1))
done
echo "secrets: $made created, $((${#NAMES[@]} - made)) kept in $DIR"
