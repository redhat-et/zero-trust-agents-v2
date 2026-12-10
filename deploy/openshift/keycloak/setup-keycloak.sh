#!/usr/bin/env bash
# Stand up the Keycloak identity plane for the zt-demo namespace.
# Idempotent: safe to re-run on a temporary cluster or an existing one.
#
# The image is deployed by a fixed index digest, so every cluster runs
# the same bytes. Every Keycloak image we can run bundles an OpenJDK
# affected by CVE-2026-114938 (Java4Shell); the mitigation is in the
# manifest and verify-keycloak.sh fails the run if it did not reach the
# JVM.
#
# --with-spiffe makes Keycloak trust the SPIRE CA for the SPIFFE IdP.
# ZT2_KEYCLOAK_ROUTE=1 exposes the realm through an edge Route; without
# it, every run removes the Route, so a rerun never re-exposes the realm.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export STATE_DIR="${STATE_DIR:-$ROOT/.zt2-state}"
# shellcheck source=deploy/openshift/lib.sh
source "$ROOT/deploy/openshift/lib.sh"

require_oc
require_cmd python3
require_cmd openssl

NAMESPACE="${ZT2_KEYCLOAK_NAMESPACE:-zt-demo}"
REALM="${ZT2_KEYCLOAK_REALM:-zt}"
IMAGE="${ZT2_KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.8.2}"
DIR="$ROOT/deploy/openshift/keycloak"

WITH_SPIFFE=0
RESET=0
for arg in "$@"; do
    case "$arg" in
        --with-spiffe) WITH_SPIFFE=1 ;;
        --reset) RESET=1 ;;
        *)
            printf "unknown argument: %s (use --with-spiffe, --reset)\n" "$arg" >&2
            exit 2
            ;;
    esac
done

echo "== pinning $IMAGE by digest =="
# Deploy by the multi-arch index digest, never by tag: one index serves
# every architecture (a per-arch digest would break arm64 clusters), and
# the digest names fixed bytes, so every run deploys the same image even
# after upstream re-pushes the tag. Set ZT2_KEYCLOAK_IMAGE_DIGEST (and
# ZT2_KEYCLOAK_IMAGE with it) to roll forward deliberately.
EXPECTED_DIGEST="${ZT2_KEYCLOAK_IMAGE_DIGEST:-sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3}"
PINNED="${IMAGE%%@*}@${EXPECTED_DIGEST}"
# skopeo rejects tag+digest references (Kubernetes accepts them and
# ignores the tag), so check the digest against the bare repository.
repo="${IMAGE%%@*}"
[[ "${repo##*/}" == *:* ]] && repo="${repo%:*}"
require_cmd skopeo
# Fail now rather than as an ImagePullBackOff after the rollout timeout.
skopeo inspect --raw "docker://${repo}@${EXPECTED_DIGEST}" >/dev/null ||
    { printf "pinned image %s is not pullable\n" "$PINNED" >&2; exit 1; }
# Tag drift is information, not an error: the pin still deploys.
if [[ "$IMAGE" != *@* ]]; then
    current="sha256:$(skopeo inspect --raw "docker://$IMAGE" | sha256sum | cut -d' ' -f1)" ||
        current="unknown (tag lookup failed)"
    [[ "$current" == "$EXPECTED_DIGEST" ]] ||
        printf "note: %s now resolves to %s; deploying the pinned %s\n" \
            "$IMAGE" "$current" "$EXPECTED_DIGEST" >&2
fi
echo "pinned: $PINNED"

echo "== namespace and credentials =="
oc create namespace "$NAMESPACE" >/dev/null 2>&1 || true
if ! oc -n "$NAMESPACE" get secret keycloak-admin >/dev/null 2>&1; then
    password="$(openssl rand -hex 16)"
    oc -n "$NAMESPACE" create secret generic keycloak-admin \
        --from-literal=password="$password" >/dev/null
fi

if [[ "$RESET" == "1" ]]; then
    # Realm import is one-shot: an existing realm is never re-imported.
    # Dropping the PVC is the only way to pick up a changed export.
    echo "== reset: dropping Keycloak state =="
    oc -n "$NAMESPACE" scale deployment/keycloak --replicas=0 >/dev/null 2>&1 || true
    oc -n "$NAMESPACE" wait --for=delete pod -l app=keycloak --timeout=120s >/dev/null 2>&1 || true
    oc -n "$NAMESPACE" delete pvc keycloak-data --ignore-not-found >/dev/null
fi

echo "== realm import ConfigMap =="
# The export names its realm, and the import creates exactly that name,
# so a ZT2_KEYCLOAK_REALM override has to be rendered into the export
# or the issuer and verifier point at a realm that does not exist.
realm_export="$DIR/realm-zt.json"
if [[ "$REALM" != "zt" ]]; then
    realm_export="$(mktemp)"
    trap 'rm -f "$realm_export"' EXIT
    python3 - "$DIR/realm-zt.json" "$REALM" >"$realm_export" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    export = json.load(f)
export["realm"] = sys.argv[2]
json.dump(export, sys.stdout, indent=2)
PY
fi
oc -n "$NAMESPACE" create configmap keycloak-realm \
    --from-file=realm-zt.json="$realm_export" \
    --dry-run=client -o yaml |
    oc apply -f - >/dev/null

if [[ "$WITH_SPIFFE" == "1" ]]; then
    echo "== SPIFFE identity provider: trusting the SPIRE CA =="
    spire_pod="$(oc -n spire get pods \
        -l app.kubernetes.io/instance=spire,app.kubernetes.io/name=server \
        -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
    [[ -n "$spire_pod" ]] || spire_pod="$(oc -n spire get pod spire-server-0 \
        -o jsonpath='{.metadata.name}' 2>/dev/null || true)"
    [[ -n "$spire_pod" ]] ||
        { printf "no SPIRE server pod found; run the SPIRE stage first or drop --with-spiffe\n" >&2; exit 1; }
    bundle="$(oc -n spire exec "$spire_pod" -c spire-server -- \
        /opt/spire/bin/spire-server bundle show -format pem)" ||
        { printf "could not read the SPIRE trust bundle\n" >&2; exit 1; }
    oc -n "$NAMESPACE" create secret generic keycloak-spire-ca \
        --from-literal=bundle.pem="$bundle" \
        --dry-run=client -o yaml |
        oc apply -f - >/dev/null
fi

echo "== Keycloak =="
rendered="$(sed -e "s|@KEYCLOAK_IMAGE@|$PINNED|" \
    -e "s|@KEYCLOAK_NAMESPACE@|$NAMESPACE|g" \
    -e "s|@KEYCLOAK_REALM@|$REALM|g" "$DIR/keycloak.yaml")"
# One kind per document; split the Deployment from the PVC and Service.
deployment="$(awk -v RS='\n---\n' '/\nkind: Deployment\n/' <<<"$rendered")"
others="$(awk -v RS='\n---\n' -v ORS='\n---\n' '!/\nkind: Deployment\n/' <<<"$rendered")"
if [[ "$WITH_SPIFFE" == "1" ]]; then
    # Keycloak 26.8 has no generic outbound truststore option, so an
    # init container converts the single CA certificate to PKCS12 and
    # the JVM points at it. This also replaces the default public CA
    # store; Keycloak makes no other outbound TLS calls in this demo.
    # The patch is merged before the apply, not patched in after it, so
    # every run applies the same template and an unchanged rerun does
    # not replace the pod (and the port-forward bound to it).
    patch_json="$(sed "s|@KEYCLOAK_IMAGE@|$PINNED|" "$DIR/keycloak-spiffe-patch.json")"
    deployment="$(oc patch --local --type=strategic -p "$patch_json" \
        -f - -o yaml <<<"$deployment")" ||
        { printf "could not merge the SPIFFE truststore into the Keycloak deployment\n" >&2; exit 1; }
fi
printf "%s\n---\n%s\n" "$others" "$deployment" | oc apply -f - >/dev/null
oc -n "$NAMESPACE" rollout status deployment/keycloak --timeout=300s

# The Route exposes the whole realm, token endpoint included, through the
# cluster router. Nothing in the demo needs it (tokens are acquired over
# a loopback port-forward), so it is opt-in, and every run without the
# opt-in converges to no Route and no router ingress.
if [[ "${ZT2_KEYCLOAK_ROUTE:-0}" == "1" ]]; then
    if ! oc -n "$NAMESPACE" get route keycloak >/dev/null 2>&1; then
        # Edge termination serves the router's wildcard cert, so the
        # printed https:// URL is real, not http with an https scheme.
        oc -n "$NAMESPACE" create route edge keycloak \
            --service=keycloak --port=http >/dev/null
    fi
    # Admit the router to Keycloak only, not to every zt-demo pod. This
    # policy isolates the Keycloak pod, so it must also admit its one
    # in-cluster client, the token issuer's JWKS fetch: in a namespace
    # other than zt-demo no other policy would. One policy keeps the
    # opt-out a single delete, so no leftover can isolate Keycloak.
    oc apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-router-to-keycloak
  namespace: $NAMESPACE
spec:
  podSelector:
    matchLabels:
      app: keycloak
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: openshift-ingress
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: zt-demo
          podSelector:
            matchLabels:
              app: token-issuer
      ports:
        - port: 8080
          protocol: TCP
EOF
    route="https://$(oc -n "$NAMESPACE" get route keycloak -o jsonpath='{.spec.host}')"
else
    oc -n "$NAMESPACE" delete route keycloak --ignore-not-found >/dev/null
    oc -n "$NAMESPACE" delete networkpolicy allow-router-to-keycloak \
        --ignore-not-found >/dev/null
    route="none (set ZT2_KEYCLOAK_ROUTE=1 to expose the realm)"
fi

issuer="http://keycloak.${NAMESPACE}.svc:8080/realms/${REALM}"
state_set ZT2_KEYCLOAK_ISSUER "$issuer"
state_set ZT2_KEYCLOAK_TOKEN_URL "${issuer}/protocol/openid-connect/token"
state_set ZT2_KEYCLOAK_JWKS_URL "${issuer}/protocol/openid-connect/certs"
state_set ZT2_KEYCLOAK_ROUTE_URL "$route"

"$DIR/verify-keycloak.sh"

cat <<EOF

Keycloak ready.
  issuer:  $issuer
  route:   $route
  realm:   $REALM (imported once; delete PVC keycloak-data to re-import)
EOF
