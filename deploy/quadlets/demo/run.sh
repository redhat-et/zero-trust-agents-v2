#!/usr/bin/env bash
# Demo: four agents, two services, and who may read what.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=../common.sh
. ../common.sh

TARVIK=ghcr.io/redhat-et/tarvik:0.24.0
DEMO="$QUADLETS/agent-identity-demo"
AGENTS="alice-finance alice-hr carol-finance nobody-finance"
DEMO_SERVICES="documents-finance documents-hr demo-model"
domain=$(trust_domain)
# The folder that setup.sh gave to the token issuer
delegations=$(sed -n 's|^Volume=\(.*\):/delegations:.*|\1|p' "$UNITS/token-issuer.container")/delegations.yaml

if [ "${1:-}" = --cleanup ]; then
  # shellcheck disable=SC2086
  systemctl --user stop $AGENTS $DEMO_SERVICES 2>/dev/null || true
  echo "delegations: []" > "$delegations"
  echo '{"entries": []}' > "$DEMO/none.json"
  ../sync-spire.sh "$DEMO/none.json" --prune
  rm -rf "$DEMO"
  systemctl --user daemon-reload
  for a in $AGENTS; do podman volume rm -f "tarvik-$a-workspace" >/dev/null; done
  podman secret rm demo-model-key >/dev/null
  exit
fi
[ $# = 0 ] || die "usage: run.sh [--cleanup]"
if [ ! -d "$DEMO" ] && ! grep -q '^delegations: \[\]' "$delegations"; then
  die "$delegations already has agents. The demo would replace them, so it needs a server without agents"
fi

echo "Preparing the services and agents ..."
podman build -q -t localhost/document-service:latest -f ../../podman/Containerfile.document-service ../../.. >/dev/null &
podman build -q -t localhost/demo-model:latest -f model/Containerfile ../../.. >/dev/null &
podman image exists "$TARVIK" || podman pull -q "$TARVIK" >/dev/null
wait
printf 'not-a-real-key' | podman secret create --replace demo-model-key - >/dev/null

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
podman run --rm --user 0 -v "$PWD/agents:/agents:ro,z" -v "$out:/out:Z" "$TARVIK" \
  deploy --target quadlet --manifest /agents --output /out --trust-domain "$domain" \
  --svid-audience http://token-issuer:8080 --spire-socket-dir "$DATA/spire/socket" >/dev/null
mkdir -p "$DEMO"
rm "$out/tarvik.network" # setup.sh has already installed it
cp -R "$out"/* units/*.container "$DEMO/"
cat "$out/identity/delegations.yaml" > "$delegations"
../sync-spire.sh "$out/identity/spire-entries.json"

systemctl --user daemon-reload
# shellcheck disable=SC2086
systemctl --user restart $DEMO_SERVICES
# A refused agent never becomes ready, so don't wait for it here.
# shellcheck disable=SC2086
systemctl --user restart --no-block $AGENTS

failed=0
check() { # <what> <pattern> <command...>: the output must match the pattern
  local what=$1 pattern=$2 text=''
  shift 2
  for _ in $(seq 20); do
    text=$("$@" 2>&1 || true)
    if grep -qE "$pattern" <<<"$text"; then
      echo "PASS  $what"
      return
    fi
    sleep 2
  done
  echo "FAIL  $what"
  tail -n 3 <<<"$text" | cut -c1-300 | sed 's/^/      /'
  failed=1
}
# shellcheck disable=SC2329 # called by check
log() { journalctl --user -u "$1" --since "$start" -o cat --no-pager; }
# shellcheck disable=SC2329 # called by check
direct_call() { # as alice-finance, in the network of the services
  podman run --rm --label io.tarvik.agent=alice-finance -v "$DATA/spire/socket:/run/spire:ro,z" --user 0 \
    --entrypoint /opt/spire/bin/spire-agent ghcr.io/spiffe/spire-agent:1.17.0 api fetch jwt -audience http://token-issuer:8080 -socketPath /run/spire/agent.sock |
    sed -n 's/^[[:space:]]*\(ey[^[:space:]]*\)$/Authorization: Bearer \1/p' | head -n 1 |
    podman run --rm -i --network identity-tools --entrypoint curl "$TARVIK" -s -m 5 -H @- \
      http://10.89.90.11:8080/documents
}
start=$(date '+%F %T')

echo
check "alice-finance reads a document of finance" "Q4 Financial Report" podman exec alice-finance tarvik ask "Read a document"
check "alice-hr is refused: Alice isn't in hr" "Forbidden" log alice-hr
check "carol-finance is refused: neither Carol nor the agent may use finance" "Forbidden" log carol-finance
check "nobody-finance is refused: it has no identity" "Unauthorized|Forbidden" log nobody-finance
check "An agent can't reach a service without Praxis" "^blocked$" \
  sh -c 'podman exec alice-finance curl -s -m 3 http://10.89.90.11:8080/healthz || echo blocked'
check "A service refuses the identity of an agent" "invalid_token" direct_call

echo
echo "What the token issuer decided:"
podman logs --since "${start/ /T}" token-issuer 2>&1 | grep -oE 'msg="token refused".*|use=final.*' | sort | uniq -c | cut -c1-200
exit $failed
