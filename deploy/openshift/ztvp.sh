# shellcheck shell=bash
# ZTVP mode for deploy/openshift/setup.sh (--ztvp): run the demo on a
# Zero Trust Validated Pattern hub, reusing its SPIRE (ZTWIM) and
# Keycloak (RHBK). The identity contract (realm zt, demo-user secret,
# sandbox ClusterSPIFFEID) comes from the pattern's zt-agents-identity
# chart; this file only checks for it and derives the values the token
# issuer and the scenario scripts need. Sourced, not executed.

ZTVP_KEYCLOAK_NS=keycloak-system
ZTVP_KEYCLOAK_SVC=keycloak-service-serving
ZTVP_USERS_SECRET=zt-agents-users
ZTVP_SPIRE_NS=zero-trust-workload-identity-manager
ZTVP_SPIRE_OIDC_SVC=spire-spiffe-oidc-discovery-provider
ZTVP_REALM=zt

# ztvp_default_image_tag — ZTVP mode needs the issuer that knows
# SUBJECT_TOKEN_JWKS_CA_FILE and exact gateway IDs; until :v2 is rebuilt
# from a commit that has them, default to the :ztvp images. An explicit
# ZT2_IMAGE_TAG always wins.
ztvp_default_image_tag() {
    ZT2_IMAGE_TAG="${ZT2_IMAGE_TAG:-ztvp}"
    export ZT2_IMAGE_TAG
}

# ztvp_users_secret_ready — the demo-user secret exists, synced from
# Vault. Checked before Argo health: a missing Vault entry makes the
# ExternalSecret fail, which Argo reports only as a Degraded app.
ztvp_users_secret_ready() {
    local ready
    ready="$(oc get externalsecret "$ZTVP_USERS_SECRET" -n "$ZTVP_KEYCLOAK_NS" \
        -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)"
    if [[ "$ready" != "True" ]] || ! oc get secret "$ZTVP_USERS_SECRET" -n "$ZTVP_KEYCLOAK_NS" >/dev/null 2>&1; then
        printf "ztvp: ExternalSecret %s/%s is not synced (Ready=%s) — add the %s entry to the pattern's secrets file and run pattern.sh make load-secrets\n" \
            "$ZTVP_KEYCLOAK_NS" "$ZTVP_USERS_SECRET" "${ready:-missing}" "$ZTVP_USERS_SECRET" >&2
        return 1
    fi
}

# ztvp_derive — set ZT2_TRUST_DOMAIN, ZT2_SPIRE_ISSUER, ZT2_APPS_DOMAIN
# and ZT2_KEYCLOAK_ISSUER from the cluster. RHBK pins its hostname to
# the Route host, so tokens carry that issuer however they are fetched.
ztvp_derive() {
    ZT2_TRUST_DOMAIN="$(oc get zerotrustworkloadidentitymanager cluster -o jsonpath='{.spec.trustDomain}')"
    ZT2_SPIRE_ISSUER="$(oc get spireserver cluster -o jsonpath='{.spec.jwtIssuer}')"
    ZT2_APPS_DOMAIN="$(oc get ingresscontroller default -n openshift-ingress-operator -o jsonpath='{.status.domain}')"
    local kc_host
    kc_host="$(oc get keycloak keycloak -n "$ZTVP_KEYCLOAK_NS" -o jsonpath='{.spec.hostname.hostname}')"
    ZT2_KEYCLOAK_ISSUER="https://${kc_host}/realms/${ZTVP_REALM}"
    local v
    for v in ZT2_TRUST_DOMAIN ZT2_SPIRE_ISSUER ZT2_APPS_DOMAIN kc_host; do
        if [[ -z "${!v}" ]]; then
            printf "ztvp: could not derive %s from the cluster\n" "$v" >&2
            return 1
        fi
    done
    export ZT2_TRUST_DOMAIN ZT2_SPIRE_ISSUER ZT2_APPS_DOMAIN ZT2_KEYCLOAK_ISSUER
}

# ztvp_probe NS URL — can a pod in NS reach URL? Reachability only, so
# no TLS bypass: curl exit 0 (served) or 60 (connected, but the probe
# pod does not trust the service CA) both mean the path is open; a
# timeout or refusal (7, 28) means a policy or a missing service.
ztvp_probe() {
    local ns="$1" url="$2" pod="zt2-ztvp-probe-$RANDOM" rc
    rc="$(oc -n "$ns" run "$pod" --image=registry.access.redhat.com/ubi9/ubi-minimal:latest \
        --restart=Never --quiet --rm -i --command -- \
        sh -c 'curl -s -o /dev/null --max-time 10 "$1"; echo "$?"' probe "$url" 2>/dev/null | tail -1)"
    [[ "$rc" == "0" || "$rc" == "60" ]]
}

# ztvp_precheck — fail early, naming what is missing, before setup
# touches the cluster.
ztvp_precheck() {
    local crd
    for crd in zerotrustworkloadidentitymanager/cluster spireserver/cluster; do
        oc get "$crd" >/dev/null 2>&1 || {
            printf "ztvp: %s not found — is this a ZTVP hub?\n" "$crd" >&2
            return 1
        }
    done
    oc get keycloak keycloak -n "$ZTVP_KEYCLOAK_NS" >/dev/null 2>&1 || {
        printf "ztvp: Keycloak CR keycloak not found in %s\n" "$ZTVP_KEYCLOAK_NS" >&2
        return 1
    }
    ztvp_users_secret_ready || return 1
    local app
    app="$(oc get applications.argoproj.io zt-agents-identity -n vp-gitops \
        -o jsonpath='{.status.sync.status}/{.status.health.status}' 2>/dev/null || true)"
    if [[ -z "$app" || "$app" == "/" ]]; then
        printf "ztvp: Argo app zt-agents-identity not found (enable it in the pattern's values-hub.yaml)\n" >&2
        return 1
    fi
    if [[ "$app" != "Synced/Healthy" ]]; then
        printf "ztvp: Argo app zt-agents-identity is '%s', want Synced/Healthy (oc describe applications.argoproj.io zt-agents-identity -n vp-gitops)\n" \
            "$app" >&2
        return 1
    fi
}

# ztvp_probe_reachability — the issuer in zt-demo must reach Keycloak
# and SPIRE's discovery JWKS; ZTVP's network policies admit both today.
ztvp_probe_reachability() {
    local url
    for url in "https://${ZTVP_KEYCLOAK_SVC}.${ZTVP_KEYCLOAK_NS}.svc:8443/realms/${ZTVP_REALM}" \
        "https://${ZTVP_SPIRE_OIDC_SVC}.${ZTVP_SPIRE_NS}.svc/keys"; do
        ztvp_probe zt-demo "$url" || {
            printf "ztvp: zt-demo cannot reach %s (a ZTVP NetworkPolicy may block it)\n" "$url" >&2
            return 1
        }
    done
}

# ztvp_user_password USER — the demo user's password from the
# ESO-synced secret.
ztvp_user_password() {
    oc get secret "$ZTVP_USERS_SECRET" -n "$ZTVP_KEYCLOAK_NS" \
        -o go-template="{{index .data \"$1-password\" | base64decode}}"
}
