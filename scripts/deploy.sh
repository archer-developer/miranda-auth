#!/usr/bin/env bash
# Deploys miranda-auth to MIRANDA_DEPLOY_HOST as a systemd --user service:
# cross-compiles a static linux/amd64 binary, installs it atomically, writes
# the unit, restarts, and health-checks /healthz over the self-signed TLS
# listener. Never touches config/*.yaml, .env or data/ on the host.
#
# A restart clears every session and unlocked key (both are in memory), so
# encrypted tools fail in every channel until users log in to Miranda
# again. The script asks first; MIRANDA_AUTH_DEPLOY_YES=1 skips the prompt.
#
# It also refuses to deploy while the keyring or webauthn database is missing
# on the host: a first start on empty databases would mint new master keys.
# MIRANDA_AUTH_ALLOW_EMPTY=1 overrides that for a deliberately empty install.
# The paths checked are the defaults (data/keyring.db, data/webauthn.db);
# keep them in sync with storage.* in the host's config.
set -euo pipefail
cd "$(dirname "$0")/.."

remote_host="${MIRANDA_DEPLOY_HOST:?set MIRANDA_DEPLOY_HOST, e.g. user@host}"
remote_dir="miranda-auth"
service_name="miranda-auth"
binary_name="miranda-auth"
healthz_port="8795" # keep in sync with config http_addr on the host
build_out="dist/${binary_name}-linux-amd64"
unit_file="$(mktemp)"
trap 'rm -f "$unit_file"' EXIT

if [ "${MIRANDA_AUTH_DEPLOY_YES:-}" != "1" ]; then
  echo "WARNING: restarting miranda-auth locks every user's key and logs everyone out."
  echo "         Encrypted tools stay unavailable until users log in to Miranda again."
  read -r -p "Continue? [y/N] " answer
  case "$answer" in
    y|Y|yes|YES) ;;
    *) echo "Aborted."; exit 1 ;;
  esac
fi

if [ "${MIRANDA_AUTH_ALLOW_EMPTY:-}" != "1" ]; then
  echo "==> Checking that the databases exist on ${remote_host}"
  if ! ssh "$remote_host" "test -f ~/${remote_dir}/data/keyring.db && test -f ~/${remote_dir}/data/webauthn.db"; then
    echo "ERROR: ~/${remote_dir}/data/keyring.db or webauthn.db is missing on the host." >&2
    echo "  Copy them from Miranda first (README, First deploy / cutover)," >&2
    echo "  or set MIRANDA_AUTH_ALLOW_EMPTY=1 for a deliberately empty install." >&2
    exit 1
  fi
fi

echo "==> Building $build_out (GOOS=linux GOARCH=amd64, CGO_ENABLED=0)"
mkdir -p dist
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$build_out" ./cmd/miranda-auth

cat >"$unit_file" <<EOF
[Unit]
Description=miranda-auth credential and key service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%h/${remote_dir}
ExecStart=%h/${remote_dir}/${service_name}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
EOF

echo "==> Uploading binary and systemd unit to ${remote_host}:~/${remote_dir}"
ssh "$remote_host" "mkdir -p ~/${remote_dir}/data ~/${remote_dir}/config ~/${remote_dir}/logs ~/.config/systemd/user && chmod 700 ~/${remote_dir}/data"
scp -q "$build_out" "${remote_host}:~/${remote_dir}/${service_name}.new"
scp -q "$unit_file" "${remote_host}:~/.config/systemd/user/${service_name}.service"

echo "==> Installing and restarting on ${remote_host}"
ssh "$remote_host" bash -s -- "$remote_dir" "$service_name" "$healthz_port" <<'REMOTE'
set -euo pipefail
remote_dir="$1"
service_name="$2"
healthz_port="$3"

cd ~/"$remote_dir"
chmod +x ~/"$remote_dir"/"$service_name".new
mv ~/"$remote_dir"/"$service_name".new ~/"$remote_dir"/"$service_name"

systemctl --user daemon-reload
systemctl --user enable --now "$service_name" >/dev/null
systemctl --user restart "$service_name"

if [ "$(loginctl show-user "$(whoami)" --property=Linger --value 2>/dev/null)" != "yes" ]; then
  echo "WARNING: lingering is not enabled — service will stop when SSH session ends." >&2
  echo "  Run once: loginctl enable-linger $(whoami)" >&2
fi

echo "--- systemctl --user status $service_name ---"
systemctl --user --no-pager -l status "$service_name" || true

echo "--- health check ---"
# -k: self-signed certificate (internal/tlscert); TLS is still negotiated.
for i in 1 2 3 4 5; do
  if curl -fsSk -m 2 "https://localhost:${healthz_port}/healthz"; then
    echo
    exit 0
  fi
  sleep 1
done
echo "healthz check failed after restart" >&2
exit 1
REMOTE

echo "==> Deploy complete"
