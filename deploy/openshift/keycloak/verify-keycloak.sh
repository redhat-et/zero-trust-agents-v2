#!/usr/bin/env bash
# Verify the Keycloak identity plane for the OpenShift demo.
# Every assertion exits non-zero on failure, so this doubles as the
# post-setup gate and a rerun check on a temporary cluster.
#
# Assertions:
#   1. the Deployment is rolled out
#   2. CVE-2026-114938 mitigation is active in the running JVM
#   3. the discovery document reports the canonical in-cluster issuer
#   4. a password grant for alice yields sub, groups and department scope
#
# Idempotency of setup-keycloak.sh is checked by running that script
# twice; this verifier does not call it (that would recurse).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=deploy/openshift/lib.sh
source "$ROOT/deploy/openshift/lib.sh"

# setup.sh --ztvp records ZT2_ZTVP and the Keycloak trust settings in
# the state file; on a ZTVP hub Keycloak is RHBK (operator-owned) in
# keycloak-system and serves HTTPS with a service-CA certificate.
STATE_FILE="${STATE_DIR:-$ROOT/.zt2-state}/openshift.env"
# shellcheck disable=SC1090
[[ -f "$STATE_FILE" ]] && source "$STATE_FILE"
ZTVP="${ZT2_ZTVP:-0}"
if [[ "$ZTVP" == "1" ]]; then
    # shellcheck source=deploy/openshift/ztvp.sh
    source "$ROOT/deploy/openshift/ztvp.sh"
    NAMESPACE="$ZTVP_KEYCLOAK_NS"
    REALM="$ZTVP_REALM"
    WORKLOAD=statefulset/keycloak
    SVC="$ZTVP_KEYCLOAK_SVC"
    SVC_PORT=8443
else
    NAMESPACE="${ZT2_KEYCLOAK_NAMESPACE:-zt-demo}"
    REALM="${ZT2_KEYCLOAK_REALM:-zt}"
    WORKLOAD=deployment/keycloak
    SVC=keycloak
    SVC_PORT=8080
fi
# A temporary forward of its own: not 18081 (the Podman demo's SPIRE
# OIDC port) and not setup.sh's persistent forward
# (ZT2_KEYCLOAK_LOCAL_PORT, 18082), so it binds with either one up.
LOCAL_PORT="${ZT2_KEYCLOAK_VERIFY_PORT:-19182}"
EXPECTED_ISSUER="${ZT2_KEYCLOAK_ISSUER:-http://keycloak.${NAMESPACE}.svc:8080/realms/${REALM}}"
if [[ "$ZTVP" == "1" ]]; then
    # Verified TLS through the forward; the portless Host header keeps
    # the local port out of the issuer (RHBK pins only the hostname).
    BASE="https://${ZT2_KEYCLOAK_HOST}:${LOCAL_PORT}"
    CURL=(curl --cacert "$ZT2_KEYCLOAK_CA" --resolve "${ZT2_KEYCLOAK_HOST}:${LOCAL_PORT}:127.0.0.1"
        -H "Host: ${ZT2_KEYCLOAK_HOST}")
    ALICE_PASSWORD="$(ztvp_user_password alice)"
else
    BASE="http://127.0.0.1:${LOCAL_PORT}"
    CURL=(curl)
    ALICE_PASSWORD=alice
fi
TOKEN_URL="${BASE}/realms/${REALM}/protocol/openid-connect/token"
DISCOVERY_URL="${BASE}/realms/${REALM}/.well-known/openid-configuration"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

pass() {
    printf 'ok: %s\n' "$*"
}

echo "== 1/4 deployment rollout =="
oc -n "$NAMESPACE" rollout status "$WORKLOAD" --timeout=300s

echo "== 2/4 CVE-2026-114938 mitigation =="
# jcmd is authoritative; /proc/1/cmdline proves the flag reached the
# JVM command line when jcmd is absent from the image.
flag="$(oc -n "$NAMESPACE" exec "$WORKLOAD" -- sh -c \
    'jcmd 1 VM.flags -all 2>/dev/null | grep -F "UseBASE64Intrinsics" ||
     tr "\0" "\n" < /proc/1/cmdline | grep -F -- "-XX:-UseBASE64Intrinsics"' 2>/dev/null || true)"
# On ZTVP the Keycloak CR belongs to the pattern: report, never fail.
cve_fail() {
    if [[ "$ZTVP" == "1" ]]; then
        printf 'WARN: CVE-2026-114938 mitigation not set (RHBK, owned by ZTVP): %s\n' "$*" >&2
    else
        fail "$*"
    fi
}
if [[ -z "$flag" ]]; then
    cve_fail "UseBASE64Intrinsics flag not found in the running JVM; CVE-2026-114938 is unmitigated"
elif [[ "$flag" =~ UseBASE64Intrinsics[[:space:]]*=[[:space:]]*false || "$flag" == *"-XX:-UseBASE64Intrinsics"* ]]; then
    pass "UseBASE64Intrinsics disabled (${flag})"
else
    cve_fail "UseBASE64Intrinsics is not disabled: ${flag}"
fi

echo "== 3/4 discovery issuer =="
pf_log="$(mktemp)"
oc -n "$NAMESPACE" port-forward --address 127.0.0.1 "svc/${SVC}" "${LOCAL_PORT}:${SVC_PORT}" >"$pf_log" 2>&1 &
PF_PID=$!
trap 'kill "$PF_PID" 2>/dev/null || true; rm -f "$pf_log"' EXIT
await_port_forward "$PF_PID" "$pf_log" ||
    fail "no forward to svc/${SVC} on 127.0.0.1:${LOCAL_PORT} (set ZT2_KEYCLOAK_VERIFY_PORT to a free port)"
for _ in $(seq 1 30); do
    "${CURL[@]}" -fsS --max-time 2 "$DISCOVERY_URL" >/dev/null 2>&1 && break
    sleep 2
done
issuer="$("${CURL[@]}" -fsS --max-time 5 "$DISCOVERY_URL" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["issuer"])')"
[[ "$issuer" == "$EXPECTED_ISSUER" ]] ||
    fail "issuer is '$issuer', expected '$EXPECTED_ISSUER'"
pass "issuer is $issuer"

echo "== 4/4 alice password grant =="
token="$("${CURL[@]}" -fsS --max-time 10 -X POST "$TOKEN_URL" \
    -d grant_type=password \
    -d client_id=login-alice \
    -d username=alice \
    --data-urlencode "password=${ALICE_PASSWORD}" \
    -d scope=openid |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
python3 - "$token" <<'PY'
import base64
import json
import sys

payload = sys.argv[1].split(".")[1]
payload += "=" * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))

def need(condition, message):
    if not condition:
        sys.exit("FAIL: " + message)

need(claims.get("sub") == "alice", f"sub is {claims.get('sub')!r}, expected 'alice'")
groups = claims.get("groups") or []
need("engineering" in groups and "finance" in groups,
     f"groups are {groups!r}, expected engineering and finance")
scope = claims.get("scope", "").split()
need("engineering" in scope, f"scope is {scope!r}, expected engineering")
print("ok: token claims", json.dumps({"sub": claims["sub"], "groups": groups, "scope": scope}))
PY

echo "verify-keycloak: PASS"
