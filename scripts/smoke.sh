#!/usr/bin/env bash
# Local smoke run: starts a freshly built ./miranda-auth on a temp config,
# exercises login, key release, logout and the rate limit over HTTPS, and
# checks the log for leaked secrets (password, session token, released
# key, client tokens). Leaves nothing behind.
# Usage: make build hashpw && ./scripts/smoke.sh
set -euo pipefail
cd "$(dirname "$0")/.."

smoke_dir="$(mktemp -d)"
cleanup() {
  if [ -f "$smoke_dir/pid" ]; then
    kill "$(cat "$smoke_dir/pid")" 2>/dev/null || true
  fi
  rm -rf "$smoke_dir"
}
trap cleanup EXIT

hash="$(./hashpw smoke-pass)"
mkdir -p "$smoke_dir/config"
cat >"$smoke_dir/config/config.yaml" <<YAML
http_addr: "127.0.0.1:18795"
tls:
  cert_file: "$smoke_dir/tls/cert.pem"
  key_file: "$smoke_dir/tls/key.pem"
clients:
  - id: miranda
    token_env: SMOKE_TOKEN_MIRANDA
    key_release: true
  - id: baby-terminal
    token_env: SMOKE_TOKEN_BABY
users:
  - username: alice
    password_hash: "$hash"
# Production's setting (config.yaml.dist); step 6 still checks that logout
# locks the key in this mode.
keys:
  lock_on_expiry: false
storage:
  webauthn_sqlite_path: "$smoke_dir/webauthn.db"
  keyring_sqlite_path: "$smoke_dir/keyring.db"
YAML

# Long random client tokens, so the leak check below can grep for them.
tok_m="$(openssl rand -hex 32)"
tok_b="$(openssl rand -hex 32)"
MIRANDA_AUTH_CONFIG_DIR="$smoke_dir/config" SMOKE_TOKEN_MIRANDA="$tok_m" SMOKE_TOKEN_BABY="$tok_b" \
  ./miranda-auth >"$smoke_dir/out.log" 2>&1 &
echo $! >"$smoke_dir/pid"

base="https://127.0.0.1:18795"
for _ in $(seq 1 50); do
  if curl -sfk -m 1 "$base/healthz" >/dev/null; then break; fi
  sleep 0.2
done

echo "1: $(curl -sk "$base/healthz")"
login="$(curl -sk -H "Authorization: Bearer $tok_m" -d '{"username":"alice","password":"smoke-pass"}' "$base/v1/login/password")"
echo "2: $(echo "$login" | grep -o '"key_bearing":[a-z]*')"
token="$(echo "$login" | sed -E 's/.*"session_token":"([^"]+)".*/\1/')"
key="$(curl -sk -H "Authorization: Bearer $tok_m" "$base/v1/keys/alice")"
key_hex="$(echo "$key" | sed -E 's/.*"key_hex":"([0-9a-f]+)".*/\1/')"
if [ -z "$key_hex" ] || [ "$key_hex" = "$key" ]; then
  echo "3: no key_hex in response: $key"
  exit 1
fi
echo "3: key_hex released (${#key_hex} hex chars)"
echo "4: $(curl -sk -H "Authorization: Bearer $tok_b" "$base/v1/keys/alice")"
echo "5: $(curl -sk -H "Authorization: Bearer $tok_m" -d "{\"session_token\":\"$token\"}" "$base/v1/logout")"
echo "6: $(curl -sk -H "Authorization: Bearer $tok_m" "$base/v1/keys/alice")"
for _ in 1 2 3 4 5; do
  curl -sk -o /dev/null -H "Authorization: Bearer $tok_b" -d '{"username":"alice","password":"wrong"}' "$base/v1/login/password"
done
limited="$(curl -sk -D - -o /dev/null -H "Authorization: Bearer $tok_b" -d '{"username":"alice","password":"wrong"}' "$base/v1/login/password")"
echo "7: $(echo "$limited" | grep -iE '^HTTP|^retry-after' | tr -d '\r' | tr '\n' ' ')"

echo "8: $(grep -c 'msg=request ' "$smoke_dir/out.log") request lines"
# Fixed strings: the password, the session token, the released key and
# both client tokens must never appear in the log, nor any bearer header.
if grep -qF -e smoke-pass -e "$token" -e "$key_hex" -e "$tok_m" -e "$tok_b" -e Bearer "$smoke_dir/out.log"; then
  echo "9: SECRET LEAKED"
  exit 1
fi
echo "9: no secrets in log"
