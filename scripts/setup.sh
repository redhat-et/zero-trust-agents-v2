#!/usr/bin/env bash
# One-command demo setup: SPIRE, OpenShell gateway, demo services, and
# provider profiles. Restarts containers, reuses state, and clears stale
# demo profiles so re-running against a dirty environment works.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export STATE_DIR="${STATE_DIR:-$ROOT/.zt2-state}"
# shellcheck source=../deploy/podman/spire/common.sh
source "$ROOT/deploy/podman/spire/common.sh"
mkdir -p "$STATE_DIR"
export SPIRE_ENV_FILE="${SPIRE_ENV_FILE:-$STATE_DIR/spire.env}"

echo "== 1/5 SPIRE (server, agent, OIDC discovery) =="
PODMAN_NETWORK=zt2 CLEANUP_EXISTING=1 bash "$ROOT/deploy/podman/spire/start-spire.sh"

# shellcheck source=/dev/null
source "$SPIRE_ENV_FILE"
export SPIRE_STATE_DIR SPIRE_AGENT_SOCKET_HOST_PATH ZT2_HOST_IP TOKEN_ISSUER_DEMO_HOST_PORT

echo "== 2/5 OpenShell gateway =="
bash "$ROOT/deploy/podman/scripts/start-gateway.sh"

echo "== 3/5 demo services (token issuer, document services) =="
bash "$ROOT/deploy/podman/scripts/start-services.sh"

echo "== 4/5 provider profiles =="
# Profiles are templates: endpoint host/port (and allowed_ips) depend on
# the host OS, so render them into the state dir before importing.
# Each profile declares the department endpoint it targets (alice-hr
# and nodelegation exercise a denial against the engineering service).
profile_dept() {
    case "$1" in
        carol-hr | carol-hr-analyst) echo hr ;;
        *) echo engineering ;;
    esac
}
# The model endpoint is the MaaS host the A2A scenarios use; override
# with MODEL_HOST/MODEL_PORT for another OpenAI-compatible endpoint.
MODEL_HOST="${MODEL_HOST:-api.enmaas.devshift.net}"
MODEL_PORT="${MODEL_PORT:-443}"
# Agent A's profile is deliberately absent: its peer endpoint is
# rendered per run by the scenario helper (see WP-B3).
PROFILES=(alice-engineering alice-hr carol-hr nodelegation
    engineering-analyst carol-hr-analyst tarvik-model)
profile_out_dir="${STATE_DIR}/profiles"
mkdir -p "$profile_out_dir"
for profile in "${PROFILES[@]}"; do
    dept="$(profile_dept "$profile")"
    sed -e "s/@DOC_HOST@/$(doc_endpoint_host "$dept")/" \
        -e "s/@DOC_PORT@/$(doc_endpoint_port "$dept")/" \
        -e "s/@ISSUER_HOST@/$(doc_endpoint_host)/" \
        -e "s/@ISSUER_PORT@/8080/" \
        -e "s|@MODEL_HOST@|$MODEL_HOST|" \
        -e "s|@MODEL_PORT@|$MODEL_PORT|" \
        -e "$(doc_allowed_ips_subst)" \
        "$ROOT/deploy/podman/profiles/$profile.yaml.in" \
        >"$profile_out_dir/$profile.yaml"
done
OS=(openshell --gateway zt2 --gateway-endpoint http://127.0.0.1:18083)

# The demo's profile IDs: every zt2-* profile (including ones scenarios
# render per run) plus the IDs this script imports, read from the
# templates so a profile outside the zt2- prefix (tarvik-model) is
# cleared too instead of failing its re-import. docsclaw-model is the
# model profile's ID from before the DocsClaw -> Tarvik rename; listing
# it clears that profile from gateways set up before the rename.
DEMO_PROFILE_IDS="$(for p in "${PROFILES[@]}"; do
    awk '/^id:/ {print $2; exit}' "$ROOT/deploy/podman/profiles/$p.yaml.in"
done | tr "\n" " ") docsclaw-model"
stale_demo_profiles() {
    "${OS[@]}" profile list 2>/dev/null | awk -v ids="$DEMO_PROFILE_IDS" '
        BEGIN { n = split(ids, a, " "); for (i = 1; i <= n; i++) want[a[i]] = 1 }
        NR > 1 && ($1 ~ /^zt2-/ || ($1 in want)) { print $1 }'
}

# Profiles are immutable per ID, so a stale zt2-* profile from an earlier
# run breaks import. Clear the dependency chain (sandboxes -> providers ->
# profiles) first; sandbox deletion is async, so wait for it before
# deleting the providers attached to them.
if [[ -n "$(stale_demo_profiles)" ]]; then
    echo "removing stale demo state (sandboxes, providers, profiles)"
    for sbx in $("${OS[@]}" sandbox list 2>/dev/null | awk 'NR>1 {print $1}'); do
        "${OS[@]}" sandbox delete "$sbx" >/dev/null 2>&1 || true
    done
    for _ in $(seq 1 20); do
        [[ -z "$("${OS[@]}" sandbox list 2>/dev/null | awk 'NR>1 {print $1}')" ]] && break
        sleep 3
    done
    for prov in $("${OS[@]}" provider list 2>/dev/null | awk 'NR>1 {print $1}'); do
        "${OS[@]}" provider delete "$prov" >/dev/null 2>&1 || true
    done
    for prof in $(stale_demo_profiles); do
        "${OS[@]}" profile delete "$prof" >/dev/null 2>&1 || true
    done
    if [[ -n "$(stale_demo_profiles)" ]]; then
        echo "warning: some demo profiles could not be deleted; import may fail" >&2
    fi
fi

for profile in "${PROFILES[@]}"; do
    "${OS[@]}" profile lint -f "$profile_out_dir/$profile.yaml" | tail -1
    "${OS[@]}" profile import -f "$profile_out_dir/$profile.yaml" | tail -1
done

echo "== 5/5 smoke test =="
SUBJECT_TOKEN="$(curl -fsS "http://127.0.0.1:${TOKEN_ISSUER_DEMO_HOST_PORT:-8090}/demo-subject-token?user=alice" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
echo "subject token minted for alice: ${SUBJECT_TOKEN:0:30}..."
"${OS[@]}" provider create --name alice-eng --type zt2-alice-engineering-v2 \
    --credential "subject_token=${SUBJECT_TOKEN}" 2>&1 | tail -1

doc_summary="$(doc_endpoint_ip) ports 18101-18105 (eng|fin|adm|hr|public)"

cat <<EOF

Demo environment ready.
  token issuer:   http://127.0.0.1:8080 (alias token-issuer.zt-demo.svc)
  doc services:   $doc_summary
  gateway:        http://127.0.0.1:18083 (name zt2)
  signing key:    $STATE_DIR/access-token-signing-key.pem (issuer only)
  token JWKS:     http://127.0.0.1:8080/.well-known/jwks.json

Run scenarios: scripts/scenario1.sh .. scenario6.sh
A2A scenarios (11-15) need LLM_API_KEY, LLM_BASE_URL and LLM_MODEL.
EOF
