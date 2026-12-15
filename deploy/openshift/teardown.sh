#!/usr/bin/env bash
# Tear down the OpenShift demo: CLI state (sandboxes, providers,
# profiles), port-forwards, Helm releases, and namespaces. Leaves the
# spire CRDs and the agent-sandbox-system namespace unless --all is
# given (CRD deletion is cluster-wide and slow).
#
# On a ZTVP hub (--ztvp, or ZT2_ZTVP=1 in the state file) SPIRE and
# Keycloak belong to the pattern: nothing SPIRE-related is touched (the
# ClusterSPIFFEID CRD is ZTWIM's), even with --all. --dry-run prints the
# destructive commands instead of running them.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export STATE_DIR="${STATE_DIR:-$ROOT/.zt2-state}"
# shellcheck source=deploy/openshift/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_oc

ALL=0
ZTVP=""
DRY_RUN=0
for arg in "$@"; do
    case "$arg" in
        --all) ALL=1 ;;
        --ztvp) ZTVP=1 ;;
        --dry-run) DRY_RUN=1 ;;
        *) printf "unknown argument: %s (usage: teardown.sh [--all] [--ztvp] [--dry-run])\n" "$arg" >&2; exit 2 ;;
    esac
done
if [[ -f "$STATE_DIR/openshift.env" ]]; then
    # shellcheck source=/dev/null
    source "$STATE_DIR/openshift.env"
fi
ZTVP="${ZTVP:-${ZT2_ZTVP:-0}}"
# The cluster is the authority, not the state file (it may be missing or
# from another run): ZTWIM present means SPIRE belongs to the pattern.
if [[ "$ZTVP" != "1" ]] && oc get zerotrustworkloadidentitymanager cluster >/dev/null 2>&1; then
    echo "ZTVP hub detected (ZTWIM present): SPIRE will not be touched"
    ZTVP=1
fi
# run CMD... — execute a destructive command, or print it under --dry-run.
run() {
    if [[ "$DRY_RUN" == "1" ]]; then
        printf 'would run: %s\n' "$*"
    else
        "$@" >/dev/null 2>&1 || true
    fi
}
# Must match the manifest setup.sh applied (deleting a different
# version's CRDs would leave resources behind).
AGENT_SANDBOX_VERSION="${AGENT_SANDBOX_VERSION:-v1.0.9}"

echo "== port-forwards =="
if [[ "$DRY_RUN" == "1" ]]; then
    echo "would stop the Keycloak and scenario port-forwards"
else
[[ -f "$STATE_DIR/keycloak-forward.pid" ]] && kill_pidfile "$STATE_DIR/keycloak-forward.pid"
[[ -f "$STATE_DIR/openshift-forward.pid" ]] && kill_pidfile "$STATE_DIR/openshift-forward.pid"
# Forwards started by the scenario-harness driver (lib-openshift.sh).
for pidfile in "$STATE_DIR"/forward-*.pid; do
    [[ -f "$pidfile" ]] || continue
    kill_pidfile "$pidfile"
done
fi

echo "== sandboxes, providers, profiles =="
OS=(openshell --gateway zt2 --gateway-endpoint "https://${ZT2_GATEWAY_ROUTE:-unset}")
if [[ "$DRY_RUN" == "1" ]]; then
    echo "would delete all sandboxes, providers and zt2-* profiles on the zt2 gateway"
elif "${OS[@]}" status >/dev/null 2>&1; then
    for sbx in $("${OS[@]}" sandbox list 2>/dev/null | awk 'NR>1 {print $1}'); do
        "${OS[@]}" sandbox delete "$sbx" >/dev/null 2>&1 || true
    done
    for prov in $("${OS[@]}" provider list 2>/dev/null | awk 'NR>1 {print $1}'); do
        "${OS[@]}" provider delete "$prov" >/dev/null 2>&1 || true
    done
    # Profiles are immutable per ID: a leftover breaks the next setup.
    for prof in $("${OS[@]}" profile list 2>/dev/null | awk 'NR>1 && $1 ~ /^zt2-/ {print $1}'); do
        if ! "${OS[@]}" profile delete "$prof" >/dev/null 2>&1; then
            printf "warning: failed to delete profile %s (the next setup will fail if it persists)\n" "$prof" >&2
        fi
    done
else
    echo "gateway not reachable; skipping CLI state cleanup"
fi

echo "== helm releases =="
run helm -n openshell uninstall openshell
[[ "$ZTVP" == "1" ]] || run helm -n spire uninstall spire

echo "== namespaces =="
run oc delete namespace zt-demo zt2-sandboxes

if [[ "$ALL" == "1" ]]; then
    if [[ "$ZTVP" == "1" ]]; then
        echo "ZTVP hub: keeping SPIRE (ZTWIM), its ClusterSPIFFEID CRD, and Keycloak"
    else
        run helm -n spire uninstall spire-crds
        run oc delete crd clusterspiffeids.spire.spiffe.io
        run oc delete namespace spire
    fi
    run oc delete namespace openshell agent-sandbox-system
    run oc delete -f "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${AGENT_SANDBOX_VERSION}/sandbox.yaml"
elif [[ "$ZTVP" == "1" ]]; then
    echo "leaving the openshell namespace and agent-sandbox-system (use --all to remove)"
else
    echo "leaving spire CRDs, spire/openshell namespaces, and agent-sandbox-system (use --all to remove)"
fi

echo "teardown complete"
