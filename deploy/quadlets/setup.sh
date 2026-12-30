#!/usr/bin/env bash
# Set up identity for agents on one server: SPIRE, the token issuer and Praxis
# as rootless Podman Quadlets. Run it again after a change: it keeps your data,
# secrets and edited files.
set -euo pipefail
called_from=$PWD
cd "$(dirname "$0")"
# shellcheck source=common.sh
. ./common.sh

usage() {
  cat <<USAGE
Usage: setup.sh --trust-domain <name> [--delegations-dir <folder>]

  --trust-domain     Name for the identities, for example agents.example.com
  --delegations-dir  Folder with delegations.yaml from "tarvik deploy". It is
                     remembered. Containers must be able to read it, and
                     SELinux labels change for all files in it
                     (default: $DATA/delegations)
USAGE
}

domain='' delegations=''
while [ $# -gt 0 ]; do
  case $1 in
    --trust-domain) domain=${2:?"--trust-domain needs a value"}; shift 2 ;;
    --delegations-dir) delegations=${2:?"--delegations-dir needs a value"}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown option $1" ;;
  esac
done

# --- Checks before the first change
[[ $domain =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || { usage >&2; die "--trust-domain needs lowercase letters, digits, dots and dashes"; }
[ "$(id -u)" != 0 ] || die "run this as the user that owns the agents, not as root"
[ "$(uname -m)" = x86_64 ] || die "Praxis has images only for x86_64, and this is $(uname -m)"
for tool in podman openssl jq systemctl; do
  command -v "$tool" >/dev/null || die "$tool is missing"
done
if [ -f "$DATA/trust-domain" ] && [ "$(trust_domain)" != "$domain" ]; then
  die "this server uses the trust domain $(trust_domain). To change it, run teardown.sh --delete-data first"
fi
umask 077
mkdir -p "$DATA"
chmod 700 "$DATA"
case $delegations in '' | /*) ;; *) delegations=$called_from/$delegations ;; esac
[ -n "$delegations" ] || delegations=$(cat "$DATA/delegations-dir" 2>/dev/null || echo "$DATA/delegations")
if [ ! -d "$delegations" ]; then
  mkdir -p "$delegations"
  chmod 755 "$delegations"
fi
delegations=$(cd "$delegations" && pwd)
for path in "$DATA" "$delegations"; do
  [[ $path =~ ^[A-Za-z0-9/._-]+$ ]] || die "the path $path has characters that a unit file can't hold"
done
case $delegations in / | "$HOME") die "use a folder of its own for the delegations, not $delegations" ;; esac
[[ $(stat -c %A "$delegations") == *r-x ]] || die "the token issuer can't read $delegations. Run: chmod 755 $delegations"
loginctl enable-linger || die "can't enable lingering, so services would stop when you log out. Run: sudo loginctl enable-linger $USER"

# --- Data and secrets
mkdir -p "$DATA"/{rights,praxis} "$DATA"/spire/{conf,server,api,node,socket} "$UNITS"
echo "$domain" > "$DATA/trust-domain"
echo "$delegations" > "$DATA/delegations-dir"

if [ ! -f "$DATA/spire/node/node.crt" ]; then
  # The certificate with which the SPIRE agent logs in. Its CA signs nothing
  # else, so the key of the CA isn't kept.
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=agent-identity-ca" \
    -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=agent-server" \
    -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" -keyout "$tmp/node.key" -out "$tmp/node.crt" 2>/dev/null
  cp "$tmp/ca.crt" "$DATA/spire/conf/node-ca.crt"
  cp "$tmp/node.key" "$tmp/node.crt" "$DATA/spire/node/"
fi

new_secret() { # <name>: from stdin, and only if it doesn't exist
  if podman secret exists "$1"; then cat >/dev/null; else podman secret create "$1" - >/dev/null; fi
}
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 2>/dev/null | new_secret identity-signing-key
openssl rand -hex 32 | tr -d '\n' | new_secret identity-proxy-secret

# --- Your files: created once, then never changed here
keep() { # <source> <target>
  if [ -f "$2" ]; then
    cmp -s "$1" "$2" || echo "Kept your version of $2"
  else
    cp "$1" "$2"
  fi
}
keep ../../config/users.yaml "$DATA/rights/users.yaml"
keep config/services.yaml "$DATA/rights/services.yaml"
keep config/praxis.yaml "$DATA/praxis/praxis.yaml"
keep config/policy.yaml "$DATA/praxis/policy.yaml"
if [ ! -f "$delegations/delegations.yaml" ]; then
  echo "delegations: []" > "$delegations/delegations.yaml"
  chmod 644 "$delegations/delegations.yaml"
fi
[[ $(stat -c %A "$delegations/delegations.yaml") == *r-- ]] ||
  die "the token issuer can't read $delegations/delegations.yaml. Run: chmod 644 $delegations/delegations.yaml"
[ -f "$QUADLETS/tarvik.network" ] || cp units/tarvik.network "$QUADLETS/tarvik.network"
# These containers aren't root. The folders hold no secrets, and the folder
# above them stays closed for other users of the server.
chmod 755 "$DATA/rights" "$DATA/praxis" "$DATA/spire/socket"
chmod 644 "$DATA"/rights/*.yaml "$DATA"/praxis/*.yaml

# --- Images, configuration and units
echo "Building the token issuer and getting the images ..."
podman build -q -t localhost/token-issuer:latest -f ../podman/Containerfile.token-issuer ../.. >/dev/null
images=$(sed -n 's/^Image=\(ghcr.*\)/\1/p' units/*.container)
for image in $images; do
  podman image exists "$image" || podman pull -q "$image" >/dev/null
done

for f in server agent oidc; do
  sed "s|@TRUST_DOMAIN@|$domain|" "config/$f.conf" > "$DATA/spire/conf/$f.conf"
done
for f in units/*.container units/identity-tools.network; do
  sed -e "s|@DATA@|$DATA|g" -e "s|@DELEGATIONS@|$delegations|g" "$f" > "$UNITS/${f##*/}"
done

# Restart only after a change
state=$({ cat "$UNITS"/* "$DATA"/spire/conf/{server,agent,oidc}.conf "$DATA"/praxis/* "$DATA/rights/services.yaml"
  podman image inspect -f '{{.Id}}' localhost/token-issuer:latest; } | sha256sum)
action=start
[ "$state" = "$(cat "$DATA/state" 2>/dev/null)" ] || action=restart

# --- Start
systemctl --user daemon-reload
systemctl --user enable --now podman.socket 2>/dev/null
# shellcheck disable=SC2086
systemctl --user $action $SERVICES 2>/dev/null || true # checked below
echo "$state" > "$DATA/state"

echo "Waiting for SPIRE ..."
for _ in $(seq 30); do
  spire healthcheck >/dev/null 2>&1 && break
  sleep 1
done
spire healthcheck >/dev/null || die "the SPIRE server doesn't start. See: journalctl --user -u spire-server"
node="spiffe://$domain/node/server"
if [ "$(spire entry show -spiffeID "$node" -output json | jq '.entries | length')" = 0 ]; then
  spire entry create -node -spiffeID "$node" -selector x509pop:subject:cn:agent-server >/dev/null
fi
agent_ok() { podman exec spire-agent /opt/spire/bin/spire-agent healthcheck -socketPath /socket/agent.sock >/dev/null 2>&1; }
for _ in $(seq 30); do
  agent_ok && break
  sleep 1
done
agent_ok || die "the SPIRE agent doesn't start. See: journalctl --user -u spire-agent"
sleep 2
for s in $SERVICES; do
  systemctl --user is-active -q "$s" || die "$s isn't running. See: journalctl --user -u $s"
done

cat <<DONE

Ready. Generate the files of your agents with:

  tarvik deploy --target quadlet --manifest <folder> --output <folder> \\
    --trust-domain $domain \\
    --svid-audience http://token-issuer:8080 \\
    --spire-socket-dir $DATA/spire/socket

Then copy identity/delegations.yaml to $delegations
and run: sync-spire.sh identity/spire-entries.json
Users and their rights are in $DATA/rights/users.yaml
DONE
