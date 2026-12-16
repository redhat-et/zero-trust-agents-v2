#!/usr/bin/env bash
# One-command OpenShift setup: SPIRE (hardened charts), Agent Sandbox
# controller, OpenShell gateway (Kubernetes compute driver, Route),
# the zt-demo services, and provider profiles. Idempotent: safe to
# re-run against an existing installation.
#
# Assumes: oc logged in to a ROSA/OpenShift >= 4.19 cluster, helm 3,
# the openshell CLI on PATH, and the v2 images already pushed to
# quay.io (deploy/openshift/build-images.sh).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export STATE_DIR="${STATE_DIR:-$ROOT/.zt2-state}"
# shellcheck source=deploy/openshift/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_cmd helm
require_cmd openshell
require_cmd curl
require_cmd python3
require_oc
mkdir -p "$STATE_DIR"

# --ztvp: run on a Zero Trust Validated Pattern hub, reusing its SPIRE
# and Keycloak instead of installing our own (deploy/openshift/ztvp.sh).
ZT2_ZTVP="${ZT2_ZTVP:-0}"
for arg in "$@"; do
    case "$arg" in
        --ztvp) ZT2_ZTVP=1 ;;
        *) printf "unknown argument: %s (usage: setup.sh [--ztvp])\n" "$arg" >&2; exit 2 ;;
    esac
done
# shellcheck source=deploy/openshift/ztvp.sh
source "$(dirname "${BASH_SOURCE[0]}")/ztvp.sh"

ZT2_QUAY_NS="${ZT2_QUAY_NS:-panni}"
# ZT2_IMAGE_TAG defaults after the mode is known: :ztvp on a ZTVP hub
# (ztvp_default_image_tag), :v2 otherwise.
SPIRE_CHART_VERSION="${SPIRE_CHART_VERSION:-0.29.0}"
SPIRE_CRDS_VERSION="${SPIRE_CRDS_VERSION:-0.5.0}"
OPENSHELL_CHART_VERSION="${OPENSHELL_CHART_VERSION:-0.1.8}"
AGENT_SANDBOX_VERSION="${AGENT_SANDBOX_VERSION:-v1.0.9}"

echo "== 0/8 prechecks =="
# Landlock requires OpenShift 4.19+ (OpenShell runtime requirement).
MINOR="$(oc get clusterversion -o jsonpath='{.items[0].status.history[0].version}' | cut -d. -f2)"
if [[ "${MINOR:-0}" -lt 19 ]]; then
    printf "OpenShift 4.%s found; 4.19+ required (Landlock)\n" "$MINOR" >&2
    exit 1
fi

# Private quay.io repos need a pull secret in the namespaces that run
# our images (openshell does not pull zt2 images, but zt-demo does;
# checking both keeps the message simple). Fail fast instead of
# letting pods sit in ImagePullBackOff.
ensure_pull_secret() {
    local ns="$1"
    if oc -n "$ns" get secret zt2-quay >/dev/null 2>&1; then
        :
    else
        # Build it from the local podman auth.json if possible.
        local auth_json="${XDG_CONFIG_HOME:-$HOME/.config}/containers/auth.json"
        if [[ -f "$auth_json" ]] && command -v yq >/dev/null 2>&1; then
            local b64auth
            b64auth="$(yq -r '.auths["quay.io"].auth // ""' "$auth_json")"
            if [[ -n "$b64auth" ]]; then
                printf '{"auths":{"quay.io":{"auth":"%s"}}}' "$b64auth" |
                    oc -n "$ns" create secret docker-registry zt2-quay \
                        --from-file=.dockerconfigjson=/dev/stdin >/dev/null
            fi
        fi
    fi
    if ! oc -n "$ns" get secret zt2-quay >/dev/null 2>&1; then
        if [[ "${ZT2_PUBLIC_IMAGES:-0}" == 1 ]]; then
            printf "quay.io pull secret 'zt2-quay' missing in namespace %s — continuing (ZT2_PUBLIC_IMAGES=1).\n" "$ns" >&2
            return 0
        fi
        printf "quay.io pull secret 'zt2-quay' missing in namespace %s.\n" "$ns" >&2
        printf "Fix (after podman login quay.io):\n" >&2
        printf "  oc -n %s create secret docker-registry zt2-quay \\\n" "$ns" >&2
        printf "    --from-file=.dockerconfigjson=<(podman login --get-login quay.io >/dev/null; cat \$XDG_CONFIG_HOME/containers/auth.json)\n" >&2
        printf "or make the quay.io/%s/zt2-* repos public, or rerun with ZT2_PUBLIC_IMAGES=1.\n" "$ZT2_QUAY_NS" >&2
        exit 1
    fi
    # Link it to the default service account so every pod in the
    # namespace can pull (the manifests do not carry imagePullSecrets).
    oc -n "$ns" secrets link default zt2-quay --for=pull >/dev/null 2>&1 || true
}

if [[ "$ZT2_ZTVP" == "1" ]]; then
    ztvp_default_image_tag
    ztvp_precheck
    ztvp_derive
    echo "ZTVP hub: trust domain $ZT2_TRUST_DOMAIN, Keycloak issuer $ZT2_KEYCLOAK_ISSUER"
fi
ZT2_IMAGE_TAG="${ZT2_IMAGE_TAG:-v2}"

echo "== 1/8 SPIRE (hardened charts) =="
if [[ "$ZT2_ZTVP" == "1" ]]; then
    echo "skipped: ZTVP provides SPIRE (ZTWIM)"
else
helm repo add spiffe https://spiffe.github.io/helm-charts-hardened/ >/dev/null 2>&1 || true
helm repo update spiffe >/dev/null
# Pre-create the SPIRE namespaces with the OpenShift labels the chart's
# own namespace templates would apply (global.openshift + the OIDC
# provider's CSI mount): enforce=privileged and SCC label sync off.
# The chart is configured with namespaces.create=false so Helm never
# fights over ownership of a namespace it did not create.
for ns in spire spire-system; do
    oc create namespace "$ns" >/dev/null 2>&1 || true
    oc label namespace "$ns" --overwrite \
        pod-security.kubernetes.io/enforce=privileged \
        pod-security.kubernetes.io/warn=privileged \
        pod-security.kubernetes.io/audit=privileged \
        security.openshift.io/scc.podSecurityLabelSync=false
done
helm upgrade --install spire-crds spiffe/spire-crds --version "$SPIRE_CRDS_VERSION" \
    -n spire --wait
# Wait for the CRDs to be established before the server release (which
# applies ClusterSPIFFEIDs) races them.
oc wait --for=condition=Established crd/clusterspiffeids.spire.spiffe.io --timeout=120s
helm upgrade --install spire spiffe/spire --version "$SPIRE_CHART_VERSION" \
    -n spire -f "$ROOT/deploy/openshift/spire/values.yaml" --wait
fi

echo "== 2/8 Agent Sandbox controller =="
oc apply -f "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${AGENT_SANDBOX_VERSION}/sandbox.yaml"
oc -n agent-sandbox-system rollout status deployment/agent-sandbox-controller --timeout=300s

echo "== 3/8 OpenShell gateway =="
oc create namespace openshell >/dev/null 2>&1 || true
oc create namespace zt2-sandboxes >/dev/null 2>&1 || true
oc apply -f "$ROOT/deploy/openshift/zt-demo/namespace.yaml"
ensure_pull_secret openshell
ensure_pull_secret zt-demo
APPS_DOMAIN="$(oc get ingresscontroller default -n openshift-ingress-operator -o jsonpath='{.status.domain}')"
ROUTE_HOST="zt2-gateway.${APPS_DOMAIN}"
helm upgrade --install openshell oci://ghcr.io/nvidia/openshell/helm-chart \
    --version "$OPENSHELL_CHART_VERSION" \
    -n openshell -f "$ROOT/deploy/openshift/openshell/values.yaml" \
    --set openshiftRoute.host="$ROUTE_HOST" \
    --set "pkiInitJob.serverDnsNames[0]=$ROUTE_HOST" \
    --wait
# Trust the deployment's own CA for inspected egress. The gateway's
# chart certificate is self-signed and supervisors verify upstream
# against webpki-roots plus the system bundle, so an in-cluster peer is
# otherwise unverifiable (OPA ALLOWED, then NET:FAIL). OpenShell 0.1.7+
# lets an operator supply a bundle: the chart mounts this ConfigMap into
# the gateway and passes the path to supervisors.
CA_PEM="$(oc -n openshell get secret openshell-server-tls \
    -o go-template='{{index .data "ca.crt" | base64decode}}')"
oc -n openshell create configmap zt2-peer-ca \
    --from-literal=ca.crt="$CA_PEM" --dry-run=client -o yaml |
    oc apply -f - >/dev/null
helm upgrade openshell oci://ghcr.io/nvidia/openshell/helm-chart \
    --version "$OPENSHELL_CHART_VERSION" -n openshell --reuse-values \
    --set supervisor.network.additionalCaConfigMapName=zt2-peer-ca \
    --wait >/dev/null
oc -n openshell rollout status statefulset/openshell --timeout=300s
# Supervisor pods (in zt2-sandboxes) mount the chart's client TLS
# secret; without it they stay in ContainerCreating and sandboxes hang
# in ConfigurationPending until the 300s admission timeout. Replace,
# not apply: the exported yaml carries a stale resourceVersion.
oc -n zt2-sandboxes delete secret openshell-client-tls --ignore-not-found >/dev/null
oc get secret openshell-client-tls -n openshell -o json |
    python3 -c 'import json,sys
s = json.load(sys.stdin)
s["metadata"] = {"name": s["metadata"]["name"], "namespace": "zt2-sandboxes"}
json.dump(s, sys.stdout)' |
    oc apply -n zt2-sandboxes -f - >/dev/null
wait_route() {
    # The gateway's TLS cert is chart-generated (self-signed) and the
    # Route terminates passthrough, so: -k, and any HTTP response --
    # including the gRPC listener's 404 -- proves the Route is
    # admitted and the gateway is answering.
    for _ in $(seq 1 30); do
        if curl -ksS --max-time 5 -o /dev/null "https://$ROUTE_HOST/" 2>/dev/null; then
            return 0
        fi
        sleep 5
    done
    printf "gateway Route %s did not become healthy\n" "$ROUTE_HOST" >&2
    return 1
}
wait_route

echo "== 4/8 zt-demo services =="
oc apply -f "$ROOT/deploy/openshift/zt-demo/namespace.yaml"
# Read once here: step 5 deploys Keycloak and step 6 forwards to it, and
# the token issuer verifies against the same namespace and realm.
if [[ "$ZT2_ZTVP" == "1" ]]; then
    KEYCLOAK_NAMESPACE="$ZTVP_KEYCLOAK_NS"
    KEYCLOAK_REALM="$ZTVP_REALM"
    KEYCLOAK_SVC="$ZTVP_KEYCLOAK_SVC"
    KEYCLOAK_SVC_PORT=8443
else
    KEYCLOAK_NAMESPACE="${ZT2_KEYCLOAK_NAMESPACE:-zt-demo}"
    KEYCLOAK_REALM="${ZT2_KEYCLOAK_REALM:-zt}"
    KEYCLOAK_SVC=keycloak
    KEYCLOAK_SVC_PORT=8080
fi
gen_signing_key() {
    local key
    key="$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256)"
    if [[ "$key" != *"BEGIN PRIVATE KEY"* ]]; then
        printf "openssl could not generate the access-token signing key\n" >&2
        return 1
    fi
    printf '%s\n' "$key"
}
if ! oc -n zt-demo get secret zt2-secrets >/dev/null 2>&1; then
    signing_key="$(gen_signing_key)"
    oc -n zt-demo create secret generic zt2-secrets \
        --from-literal=access-token-signing-key="$signing_key" >/dev/null
elif [[ -z "$(oc -n zt-demo get secret zt2-secrets \
    -o jsonpath='{.data.access-token-signing-key}')" ]]; then
    # A secret from an earlier run carries the retired shared secret but
    # no signing key; add one without disturbing anything else.
    signing_key="$(gen_signing_key)"
    signing_key_b64="$(printf '%s' "$signing_key" | base64 | tr -d '\n')"
    oc -n zt-demo patch secret zt2-secrets --type merge \
        -p "{\"data\":{\"access-token-signing-key\":\"${signing_key_b64}\"}}" >/dev/null
fi
# The shared secret is no longer used by any workload.
oc -n zt-demo patch secret zt2-secrets --type merge \
    -p '{"data":{"access-token-secret":null}}' >/dev/null 2>&1 || true
oc apply -f "$ROOT/deploy/openshift/zt-demo/token-issuer.yaml"
# The manifest carries the zt-demo/zt defaults; re-derive them from the
# same variables setup-keycloak.sh uses so an override moves the issuer
# with the realm it verifies against.
if [[ "$ZT2_ZTVP" == "1" ]]; then
    ztvp_probe_reachability
    # ZTVP's SPIRE and Keycloak both serve service-CA certificates; the
    # issuer trusts exactly that bundle for both JWKS fetches. The
    # gateway ID is exact (no trailing slash): ZTVP's fallback identity
    # covers every service account in the openshell namespace.
    oc apply -f "$ROOT/deploy/openshift/zt-demo/ztvp-service-ca.yaml" >/dev/null
    oc -n zt-demo set volume deployment/token-issuer --add --overwrite \
        --name=zt2-service-ca --type=configmap --configmap-name=zt2-service-ca \
        --mount-path=/etc/service-ca --read-only >/dev/null
    oc -n zt-demo set env deployment/token-issuer \
        SPIRE_ISSUER="$ZT2_SPIRE_ISSUER" \
        SPIRE_JWKS_URI="https://${ZTVP_SPIRE_OIDC_SVC}.${ZTVP_SPIRE_NS}.svc/keys" \
        SPIRE_JWKS_CA_FILE=/etc/service-ca/service-ca.crt \
        GATEWAY_TRUST_DOMAIN_PREFIX="spiffe://${ZT2_TRUST_DOMAIN}/ns/openshell/sa/openshell" \
        SUPERVISOR_TRUST_DOMAIN_PREFIX="spiffe://${ZT2_TRUST_DOMAIN}/openshell/sandbox/" \
        SUBJECT_TOKEN_ISSUER="$ZT2_KEYCLOAK_ISSUER" \
        SUBJECT_TOKEN_JWKS_URL="https://${KEYCLOAK_SVC}.${KEYCLOAK_NAMESPACE}.svc:8443/realms/${KEYCLOAK_REALM}/protocol/openid-connect/certs" \
        SUBJECT_TOKEN_JWKS_CA_FILE=/etc/service-ca/service-ca.crt >/dev/null
else
    subject_issuer="http://keycloak.${KEYCLOAK_NAMESPACE}.svc:8080/realms/${KEYCLOAK_REALM}"
    oc -n zt-demo set env deployment/token-issuer \
        SUBJECT_TOKEN_ISSUER="$subject_issuer" \
        SUBJECT_TOKEN_JWKS_URL="${subject_issuer}/protocol/openid-connect/certs" >/dev/null
fi
oc apply -f "$ROOT/deploy/openshift/zt-demo/document-services.yaml"
oc apply -f "$ROOT/deploy/openshift/zt-demo/networkpolicy.yaml"
# The images use the mutable :v2 tag with imagePullPolicy: Always, so
# an unchanged manifest does not roll a rebuilt image — restart to
# pick it up (the runbook's "rebuild then re-run setup" flow).
# The manifests name quay.io/panni/*:v2; ZT2_QUAY_NS / ZT2_IMAGE_TAG
# point the services at another build (e.g. a branch image) instead.
if [[ "$ZT2_QUAY_NS/$ZT2_IMAGE_TAG" != "panni/v2" ]]; then
    oc -n zt-demo set image deployment/token-issuer \
        "token-issuer=quay.io/${ZT2_QUAY_NS}/zt2-token-issuer:${ZT2_IMAGE_TAG}" >/dev/null
    for dept in engineering finance admin hr public; do
        oc -n zt-demo set image "deployment/document-$dept" \
            "*=quay.io/${ZT2_QUAY_NS}/zt2-document-service:${ZT2_IMAGE_TAG}" >/dev/null
    done
fi
oc -n zt-demo rollout restart deployment/token-issuer >/dev/null
for dept in engineering finance admin hr public; do
    oc -n zt-demo rollout restart "deployment/document-$dept" >/dev/null
done
wait_rollout zt-demo deployment/token-issuer
for dept in engineering finance admin hr public; do
    wait_rollout zt-demo "deployment/document-$dept"
done

echo "== 5/8 Keycloak (identity plane) =="
if [[ "$ZT2_ZTVP" == "1" ]]; then
    echo "skipped: ZTVP provides Keycloak (RHBK, realm $KEYCLOAK_REALM from zt-agents-identity)"
else
    "$ROOT/deploy/openshift/keycloak/setup-keycloak.sh" --with-spiffe
fi

echo "== 6/8 Keycloak token-acquisition forward =="
# Laptop-side token acquisition: the realm issuer is the in-cluster
# Service, so a loopback forward preserves the canonical `iss` while
# keeping the UI-less password grant off a Route.
KEYCLOAK_PORT="${ZT2_KEYCLOAK_LOCAL_PORT:-18082}"
# The Keycloak forward has its own pidfile: the scenario driver must not
# mistake it for the retired subject-token minter.
[[ -f "$STATE_DIR/keycloak-forward.pid" ]] && kill_pidfile "$STATE_DIR/keycloak-forward.pid"
[[ -f "$STATE_DIR/openshift-forward.pid" ]] && kill_pidfile "$STATE_DIR/openshift-forward.pid"
nohup oc -n "$KEYCLOAK_NAMESPACE" port-forward --address 127.0.0.1 "svc/${KEYCLOAK_SVC}" "${KEYCLOAK_PORT}:${KEYCLOAK_SVC_PORT}" >"$STATE_DIR/keycloak-forward.log" 2>&1 &
FORWARD_PID=$!
echo "$FORWARD_PID" >"$STATE_DIR/keycloak-forward.pid"
trap 'kill "$FORWARD_PID" 2>/dev/null || true' EXIT
if ! await_port_forward "$FORWARD_PID" "$STATE_DIR/keycloak-forward.log"; then
    printf "no Keycloak forward on 127.0.0.1:%s (set ZT2_KEYCLOAK_LOCAL_PORT to a free port)\n" \
        "$KEYCLOAK_PORT" >&2
    exit 1
fi
# Laptop-side Keycloak calls: plain HTTP on loopback for the standalone
# driver; on ZTVP, HTTPS verified against the service CA, with the
# service hostname pinned to the loopback forward.
if [[ "$ZT2_ZTVP" == "1" ]]; then
    KEYCLOAK_HOST="${KEYCLOAK_SVC}.${KEYCLOAK_NAMESPACE}.svc"
    KEYCLOAK_CA="$STATE_DIR/service-ca.crt"
    oc get configmap openshift-service-ca.crt -n zt-demo \
        -o jsonpath='{.data.service-ca\.crt}' >"$KEYCLOAK_CA"
    KEYCLOAK_LOCAL_URL="https://${KEYCLOAK_HOST}:${KEYCLOAK_PORT}"
    # The portless Host header keeps the forward's local port out of
    # the token issuer (RHBK pins only the hostname, not the port).
    KC_CURL=(curl --cacert "$KEYCLOAK_CA" --resolve "${KEYCLOAK_HOST}:${KEYCLOAK_PORT}:127.0.0.1"
        -H "Host: ${KEYCLOAK_HOST}")
    ALICE_PASSWORD="$(ztvp_user_password alice)"
else
    KEYCLOAK_LOCAL_URL="http://127.0.0.1:${KEYCLOAK_PORT}"
    KC_CURL=(curl)
    ALICE_PASSWORD=alice
fi
ready=0
for _ in $(seq 1 20); do
    if "${KC_CURL[@]}" -fsS --max-time 2 "${KEYCLOAK_LOCAL_URL}/realms/${KEYCLOAK_REALM}" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 2
done
if [[ "$ready" != "1" ]]; then
    printf "Keycloak did not become ready at %s\n" "$KEYCLOAK_LOCAL_URL" >&2
    exit 1
fi

echo "== 7/8 provider profiles =="
OS=(openshell --gateway zt2 --gateway-endpoint "https://$ROUTE_HOST")
if ! "${OS[@]}" status >/dev/null 2>&1; then
    # Registering a remote https gateway: --local selects the mTLS
    # registration type (a plain https add assumes browser edge auth,
    # which no script can complete). The add generates throwaway local
    # certs -- immediately overwritten with the chart's client bundle
    # (openshell-client-tls), whose CA also verifies the server cert.
    # A stale 'zt2' registration from an earlier cluster points at a
    # dead Route; remove it first or the add fails on the name.
    openshell gateway remove zt2 >/dev/null 2>&1 || true
    openshell gateway add "https://$ROUTE_HOST" --name zt2 --local >/dev/null
fi
MTLS_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/openshell/gateways/zt2/mtls"
mkdir -p "$MTLS_DIR"
export MTLS_OUT="$MTLS_DIR"
oc -n openshell get secret openshell-client-tls -o jsonpath='{.data}' |
    python3 -c 'import json,sys,base64,os
d = json.load(sys.stdin)
for k, v in d.items():
    path = os.environ["MTLS_OUT"] + "/" + k
    with open(path, "wb") as f:
        f.write(base64.b64decode(v))
    os.chmod(path, 0o600)'
if ! "${OS[@]}" status >/dev/null 2>&1; then
    printf "gateway registration did not authenticate (run: openshell status)\n" >&2
    exit 1
fi
# Agent A's profile is deliberately absent: its peer endpoint is rendered
# per run by the scenario helper (see WP-B3).
PROFILES=(alice-engineering alice-hr carol-hr nodelegation
    engineering-analyst carol-hr-analyst tarvik-model)
# The demo's profile IDs: every zt2-* profile (including ones scenarios
# render per run) plus the IDs this script imports, read from the
# templates so a profile outside the zt2- prefix (tarvik-model) is
# cleared too instead of failing its re-import. docsclaw-model is the
# model profile's ID from before the DocsClaw -> Tarvik rename; listing
# it clears that profile from gateways set up before the rename.
DEMO_PROFILE_IDS="$(for p in "${PROFILES[@]}"; do
    awk '/^id:/ {print $2; exit}' "$ROOT/deploy/openshift/profiles/$p.yaml.in"
done | tr "\n" " ") docsclaw-model"
stale_demo_profiles() {
    "${OS[@]}" profile list 2>/dev/null | awk -v ids="$DEMO_PROFILE_IDS" '
        BEGIN { n = split(ids, a, " "); for (i = 1; i <= n; i++) want[a[i]] = 1 }
        NR > 1 && ($1 ~ /^zt2-/ || ($1 in want)) { print $1 }'
}
# Profiles are immutable per ID: clear the dependency chain (sandboxes
# -> providers -> profiles) from any earlier run first.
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
fi
profile_out_dir="${STATE_DIR}/openshift-profiles"
mkdir -p "$profile_out_dir"
for profile in "${PROFILES[@]}"; do
    dept="$(profile_dept "$profile")"
    substitute_profile "$ROOT/deploy/openshift/profiles/$profile.yaml.in" "$dept" \
        >"$profile_out_dir/$profile.yaml"
    "${OS[@]}" profile lint -f "$profile_out_dir/$profile.yaml" | tail -1
    "${OS[@]}" profile import -f "$profile_out_dir/$profile.yaml" | tail -1
done

echo "== 8/8 smoke test =="
SUBJECT_TOKEN="$("${KC_CURL[@]}" -fsS -X POST \
    "${KEYCLOAK_LOCAL_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=login-alice \
    -d username=alice --data-urlencode "password=${ALICE_PASSWORD}" -d scope=openid |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
echo "subject token minted for alice: ${SUBJECT_TOKEN:0:30}..."
"${OS[@]}" provider create --name alice-eng --type zt2-alice-engineering-v2 \
    --credential "subject_token=${SUBJECT_TOKEN}" 2>&1 | tail -1

state_set ZT2_DRIVER openshift
state_set ZT2_GATEWAY_ROUTE "$ROUTE_HOST"
state_set ZT2_KEYCLOAK_LOCAL_URL "$KEYCLOAK_LOCAL_URL"
state_set ZT2_KEYCLOAK_REALM "$KEYCLOAK_REALM"
state_set ZT2_ZTVP "$ZT2_ZTVP"
if [[ "$ZT2_ZTVP" == "1" ]]; then
    state_set ZT2_TRUST_DOMAIN "$ZT2_TRUST_DOMAIN"
    state_set ZT2_KEYCLOAK_ISSUER "$ZT2_KEYCLOAK_ISSUER"
    state_set ZT2_KEYCLOAK_CA "$KEYCLOAK_CA"
    state_set ZT2_KEYCLOAK_HOST "$KEYCLOAK_HOST"
    state_set ZT2_KEYCLOAK_PASSWORD_SECRET "${ZTVP_KEYCLOAK_NS}/${ZTVP_USERS_SECRET}"
else
    state_unset ZT2_TRUST_DOMAIN ZT2_KEYCLOAK_ISSUER ZT2_KEYCLOAK_CA ZT2_KEYCLOAK_HOST ZT2_KEYCLOAK_PASSWORD_SECRET
fi
state_set ZT2_STATE_DIR "$STATE_DIR"

# The port-forward must outlive this script; disarm the EXIT trap.
trap - EXIT

cat <<EOF

OpenShift demo environment ready.
  gateway:        https://$ROUTE_HOST (name zt2, registered)
  token issuer:   http://token-issuer.zt-demo.svc:8080 (in-cluster)
  doc services:   document-{engineering,finance,admin,hr,public}.zt-demo.svc:8080
  keycloak local: ${KEYCLOAK_LOCAL_URL} (pid $FORWARD_PID)
  state:          $STATE_DIR/openshift.env

Run scenarios: for s in {1..6}; do ZT2_DRIVER=openshift scripts/scenario\$s.sh; done
EOF
