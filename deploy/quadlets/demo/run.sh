#!/usr/bin/env bash
# Demo: five agents, two services, and who may read what.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=../common.sh
. ../common.sh

TARVIK=ghcr.io/redhat-et/tarvik:0.24.0
DEMO="$QUADLETS/agent-identity-demo"
AGENTS="alice-finance carol-hr alice-hr alice-engineering nobody-finance"
DEMO_SERVICES="documents-finance documents-hr demo-model"
domain=$(trust_domain)
# The folder that setup.sh gave to the token issuer
delegations=$(sed -n 's|^Volume=\(.*\):/delegations:.*|\1|p' "$UNITS/token-issuer.container")/delegations.yaml

# The demo must never touch your own agents. Before it is installed, every agent
# is yours, also one with the name of a demo agent.
other='' own=''
[ ! -d "$DEMO" ] || own=$AGENTS
for id in $(grep -oE "spiffe://[^]' \",}]+" "$delegations" || true); do
  case " $own " in *" ${id##*/} "*) ;; *) other="$other ${id##*/}" ;; esac
done

if [ "${1:-}" = --cleanup ]; then
  [ -d "$DEMO" ] || die "the demo isn't installed"
  [ -z "$other" ] || die "$delegations also has other agents:$other. Remove the agents of the demo from it yourself: $AGENTS"
  spire healthcheck >/dev/null 2>&1 || die "SPIRE isn't running, so its entries can't be deleted. Run setup.sh first"
  # shellcheck disable=SC2086
  systemctl --user stop $AGENTS $DEMO_SERVICES 2>/dev/null || true
  echo "delegations: []" > "$delegations"
  for a in $AGENTS; do
    for id in $(spire entry show -spiffeID "spiffe://$domain/agent/$a" -output json | jq -r '.entries[].id'); do
      spire entry delete -entryID "$id" >/dev/null
    done
    podman volume rm -f "tarvik-$a-workspace" >/dev/null
  done
  rm -rf "$DEMO"
  systemctl --user daemon-reload
  podman secret rm demo-model-key >/dev/null 2>&1 || true
  echo "The demo is removed."
  exit
fi
[ $# = 0 ] || die "usage: run.sh [--cleanup]"
[ -z "$other" ] || die "$delegations has other agents:$other. The demo would replace them, so it needs a server without agents"

echo "Preparing the services and agents ..."
podman build -q -t localhost/document-service:latest -f ../../podman/Containerfile.document-service ../../.. >/dev/null &
documents=$!
podman build -q -t localhost/demo-model:latest -f model/Containerfile ../../.. >/dev/null &
model=$!
podman image exists "$TARVIK" || podman pull -q "$TARVIK" >/dev/null
wait "$documents" || die "can't build the document service"
wait "$model" || die "can't build the model of the demo"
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
  # The token goes only into the pipe and not into the journal.
  podman run --rm --log-driver none --label io.tarvik.agent=alice-finance -v "$DATA/spire/socket:/run/spire:ro,z" --user 0 \
    --entrypoint /opt/spire/bin/spire-agent ghcr.io/spiffe/spire-agent:1.17.0 api fetch jwt -audience http://token-issuer:8080 -socketPath /run/spire/agent.sock |
    sed -n 's/^[[:space:]]*\(ey[^[:space:]]*\)$/Authorization: Bearer \1/p' | head -n 1 |
    podman run --rm -i --network identity-tools --entrypoint curl "$TARVIK" -s -m 5 -H @- \
      http://10.89.90.11:8080/documents
}
# shellcheck disable=SC2329 # called by check
blocked() { # curl's 7 and 28: no connection. Other errors mean that the check didn't work.
  local code=0
  podman exec alice-finance curl -s -m 3 -o /dev/null http://10.89.90.11:8080/healthz || code=$?
  case $code in 7 | 28) echo blocked ;; *) echo "curl ended with $code" ;; esac
}
# shellcheck disable=SC2329 # called by check
decision() { podman logs --since "${start/ /T}" token-issuer 2>&1; }
refused() { echo "no common right.*/agent/$1 .*audience=$2"; }
start=$(date '+%F %T')

echo
check "alice-finance reads a document of finance" "Q4 Financial Report" podman exec alice-finance tarvik ask "Read a document"
check "carol-hr reads a document of hr" "HR Guidelines" podman exec carol-hr tarvik ask "Read a document"
check "alice-hr is refused: the agent may use hr, but Alice isn't in hr" "$(refused alice-hr hr)" decision
check "alice-engineering is refused: Alice is in finance, but the agent may not use it" \
  "$(refused alice-engineering finance)" decision
check "nobody-finance is refused: it has no identity" "Unauthorized" log nobody-finance
check "An agent can't reach a service without Praxis" "^blocked$" blocked
check "A service refuses the identity of an agent" "invalid_token" direct_call

echo
echo "What the token issuer decided:"
podman logs --since "${start/ /T}" token-issuer 2>&1 | grep -oE 'msg="token refused".*|use=final.*' | sort | uniq -c | cut -c1-200
exit $failed
