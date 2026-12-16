#!/usr/bin/env bash
# Prove Keycloak authenticates clients by SPIFFE JWT-SVID end to end.
#
# Positive: a real gateway SVID from the cluster is accepted as a
# client_assertion and yields an access token.
# Negative: a tampered assertion (sub rewritten, signature no longer
# matches) is rejected with 401 invalid_client.
#
# This needs SPIRE (CSI driver, agent, OIDC provider) and an `openshell`
# namespace with an `openshell` ServiceAccount; the full setup.sh creates
# both. The foreign-trust-domain rejection is covered by the podman spike
# — one cluster has one SPIFFE trust domain, so it cannot be re-minted
# here without a second deployment.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export STATE_DIR="${STATE_DIR:-$ROOT/.zt2-state}"
# shellcheck source=deploy/openshift/lib.sh
source "$ROOT/deploy/openshift/lib.sh"

# shellcheck disable=SC1091
[[ -f "$STATE_DIR/openshift.env" ]] && source "$STATE_DIR/openshift.env"
# Same temporary port as verify-keycloak.sh; see the note there.
LOCAL_PORT="${ZT2_KEYCLOAK_VERIFY_PORT:-19182}"
if [[ "${ZT2_ZTVP:-0}" == "1" ]]; then
    # ZTVP hub: RHBK in keycloak-system over verified HTTPS; the SPIFFE
    # IdP is ZTVP's generic OIDC provider for SPIRE's discovery issuer,
    # so the assertion is a plain JWT bearer whose audience is the realm.
    # shellcheck source=deploy/openshift/ztvp.sh
    source "$ROOT/deploy/openshift/ztvp.sh"
    NAMESPACE="$ZTVP_KEYCLOAK_NS"
    REALM="$ZTVP_REALM"
    SVC="$ZTVP_KEYCLOAK_SVC"
    SVC_PORT=8443
    BASE="https://${ZT2_KEYCLOAK_HOST}:${LOCAL_PORT}"
    CURL=(curl --cacert "$ZT2_KEYCLOAK_CA" --resolve "${ZT2_KEYCLOAK_HOST}:${LOCAL_PORT}:127.0.0.1"
        -H "Host: ${ZT2_KEYCLOAK_HOST}")
    SVID_AUDIENCE="${ZT2_SVID_AUDIENCE:-$ZT2_KEYCLOAK_ISSUER}"
    ASSERTION_TYPE="${ZT2_ASSERTION_TYPE:-urn:ietf:params:oauth:client-assertion-type:jwt-bearer}"
    KC_LOGS=(statefulset/keycloak)
    # The generic OIDC IdP reports a bad signature as a failed client
    # authentication (400 unauthorized_client), not 401 invalid_client.
    REJECT_STATUS=400
    REJECT_ERROR=unauthorized_client
else
    NAMESPACE="${ZT2_KEYCLOAK_NAMESPACE:-zt-demo}"
    REALM="${ZT2_KEYCLOAK_REALM:-zt}"
    SVC=keycloak
    SVC_PORT=8080
    BASE="http://127.0.0.1:${LOCAL_PORT}"
    CURL=(curl)
    SVID_AUDIENCE="${ZT2_SVID_AUDIENCE:-http://keycloak.${NAMESPACE}.svc:8080/realms/${REALM}}"
    ASSERTION_TYPE=urn:ietf:params:oauth:client-assertion-type:jwt-spiffe
    KC_LOGS=(deploy/keycloak)
    REJECT_STATUS=401
    REJECT_ERROR=invalid_client
fi
TOKEN_URL="${BASE}/realms/${REALM}/protocol/openid-connect/token"
GATEWAY_SPIFFE_ID="spiffe://${ZT2_TRUST_DOMAIN:-openshell.local}/ns/openshell/sa/openshell"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

echo "== fetching the gateway SVID (audience $SVID_AUDIENCE) =="
oc -n openshell delete pod zt2-gw-svid --ignore-not-found >/dev/null 2>&1 || true
sed "s|@SVID_AUDIENCE@|$SVID_AUDIENCE|" "$ROOT/deploy/openshift/svid-helper-gateway.yaml" |
    oc -n openshell apply -f - >/dev/null
phase=""
for _ in $(seq 1 40); do
    phase="$(oc -n openshell get pod zt2-gw-svid -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    [[ "$phase" == "Succeeded" || "$phase" == "Failed" ]] && break
    sleep 2
done
[[ "$phase" == "Succeeded" ]] ||
    fail "gateway SVID helper ended in phase '$phase'; run: oc -n openshell logs zt2-gw-svid"
svid="$(oc -n openshell logs zt2-gw-svid 2>/dev/null | awk '/^\t/ {print $1; exit}')"
oc -n openshell delete pod zt2-gw-svid --ignore-not-found >/dev/null 2>&1 || true
[[ -n "$svid" ]] || fail "helper printed no JWT-SVID"
echo "ok: SVID fetched (${#svid} bytes)"

echo "== client_credentials with the SVID =="
work="$(mktemp -d)"
ok="$work/ok.json"
bad="$work/bad.json"
oc -n "$NAMESPACE" port-forward --address 127.0.0.1 "svc/${SVC}" "${LOCAL_PORT}:${SVC_PORT}" >"$work/pf.log" 2>&1 &
PF_PID=$!
trap 'kill "$PF_PID" 2>/dev/null || true; rm -rf "$work"' EXIT
await_port_forward "$PF_PID" "$work/pf.log" ||
    fail "no forward to svc/${SVC} on 127.0.0.1:${LOCAL_PORT} (set ZT2_KEYCLOAK_VERIFY_PORT to a free port)"
for _ in $(seq 1 30); do
    "${CURL[@]}" -fsS --max-time 2 "${BASE}/realms/${REALM}/.well-known/openid-configuration" >/dev/null 2>&1 && break
    sleep 2
done

status="$("${CURL[@]}" -sS -o "$ok" -w '%{http_code}' -X POST "$TOKEN_URL" \
    -d grant_type=client_credentials \
    -d client_id="$GATEWAY_SPIFFE_ID" \
    -d client_assertion_type="$ASSERTION_TYPE" \
    -d client_assertion="$svid")"
if [[ "$status" != "200" ]]; then
    oc -n "$NAMESPACE" logs "${KC_LOGS[@]}" --tail=40 2>/dev/null |
        grep -iE 'spiffe|jwks|bundle|invalid|error' | tail -10 >&2 || true
    fail "client_credentials returned $status: $(cat "$ok")"
fi
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("access_token") else 1)' "$ok" ||
    fail "200 response carried no access_token"
echo "ok: Keycloak issued a token for $GATEWAY_SPIFFE_ID"

echo "== tampered assertion is rejected =="
tampered="$(python3 - "$svid" <<'PY'
import base64
import json
import sys

header, payload, signature = sys.argv[1].split(".")
payload += "=" * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
claims["sub"] = "spiffe://evil.example/ns/x/sa/y"
body = json.dumps(claims, separators=(",", ":")).encode()
print(f"{header}.{base64.urlsafe_b64encode(body).rstrip(b'=').decode()}.{signature}")
PY
)"
status="$("${CURL[@]}" -sS -o "$bad" -w '%{http_code}' -X POST "$TOKEN_URL" \
    -d grant_type=client_credentials \
    -d client_id="$GATEWAY_SPIFFE_ID" \
    -d client_assertion_type="$ASSERTION_TYPE" \
    -d client_assertion="$tampered")"
[[ "$status" == "$REJECT_STATUS" ]] ||
    fail "tampered assertion returned $status, expected $REJECT_STATUS: $(cat "$bad")"
grep -q "\"error\":\"${REJECT_ERROR}\"" "$bad" ||
    fail "tampered assertion did not return $REJECT_ERROR: $(cat "$bad")"
! grep -q access_token "$bad" || fail "tampered assertion was issued a token"
echo "ok: tampered assertion rejected with $REJECT_STATUS $REJECT_ERROR"

echo "verify-spiffe-auth: PASS"
