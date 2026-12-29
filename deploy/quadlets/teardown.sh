#!/usr/bin/env bash
# Stop and remove SPIRE, the token issuer and Praxis. Agents stay.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=common.sh
. ./common.sh

data=''
case ${1:-} in
  '') ;;
  --delete-data) data=1 ;;
  *) echo "Usage: teardown.sh [--delete-data]"; echo; echo "  --delete-data  Also delete identities, secrets and your edited files"; [ "$1" = --help ] || [ "$1" = -h ]; exit ;;
esac

# shellcheck disable=SC2086
systemctl --user stop $SERVICES 2>/dev/null || true
rm -f "$UNITS"/*.container
# Your own services can't start without the network and its unit.
if grep -rqs --include='*.container' 'identity-tools\.network' "$QUADLETS"; then
  echo "The network identity-tools stays, because other units use it."
else
  podman network rm identity-tools >/dev/null 2>&1 || true
  systemctl --user stop identity-tools-network 2>/dev/null || true
  rm -rf "$UNITS"
fi
systemctl --user daemon-reload
# shellcheck disable=SC2153 # DATA is from common.sh
rm -f "$DATA/state"
if [ -n "$data" ]; then
  podman secret rm identity-signing-key identity-proxy-secret >/dev/null 2>&1 || true
  podman unshare rm -rf "$DATA"
  echo "Deleted $DATA and the secrets."
else
  echo "Your data stays in $DATA. Run setup.sh to start again."
fi
echo "The network tarvik and all agents stay."
