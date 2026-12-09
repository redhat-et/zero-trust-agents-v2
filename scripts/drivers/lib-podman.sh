#!/usr/bin/env bash
# Podman driver for the scenario harness. Sourced by scripts/lib.sh when
# ZT2_DRIVER=podman (the default). Defines the driver contract: the OS
# array, host/sandbox URL variables, sandbox lifecycle helpers, and the
# SVID fetch helpers. Everything here is Podman-specific; the scenario
# scripts go through lib.sh and never call podman directly.
set -euo pipefail

# setup.sh writes the SPIRE state paths (including the agent's Workload
# API socket) to <state>/spire.env; source it when the caller hasn't.
if [[ (-z "${SPIRE_AGENT_SOCKET_HOST_PATH:-}" || -z "${ZT2_HOST_IP:-}" ||
    -z "${TOKEN_ISSUER_DEMO_HOST_PORT:-}") && -f "$STATE_DIR/spire.env" ]]; then
    # shellcheck source=/dev/null
    source "$STATE_DIR/spire.env"
    export SPIRE_STATE_DIR SPIRE_AGENT_SOCKET_HOST_PATH ZT2_HOST_IP \
        TOKEN_ISSUER_DEMO_HOST_PORT
fi
OS=(openshell --gateway zt2 --gateway-endpoint http://127.0.0.1:18083)
# shellcheck source=../../deploy/podman/spire/common.sh
source "$ROOT/deploy/podman/spire/common.sh"

# Agent (DocsClaw) sandboxes run the derived image; the model endpoint is
# a host-published MaaS host reached through its own provider profile.
AGENT_IMAGE="${DOCSCLAW_IMAGE:-ghcr.io/redhat-et/docsclaw:0.21.0-openshell}"
# Where agent configs and the serve log live inside a sandbox. Container
# sandboxes keep the image's writable /workspace.
WORKSPACE_DIR="/workspace"
# The issuer as a sandbox reaches it: the published host port through
# nip.io, never the .svc alias (the supervisor's resolver cannot map it).
ISSUER_EGRESS_HOST="$(doc_endpoint_host)"

# Agent-to-agent reach. The gateway's exposed-service URL
# (<workspace>--<sandbox>--<service>.openshell.localhost) resolves to
# loopback inside the podman VM, which the supervisor refuses as an
# upstream destination, so A reaches B through a host-published relay
# (openshell forward service) on a fixed port instead. See the B3 run log.
A2A_HOST="$ISSUER_EGRESS_HOST"
A2A_PORT="${ZT2_A2A_PORT:-18800}"
A2A_HR_PORT="${ZT2_A2A_HR_PORT:-18810}"
ENGINEERING_URL="http://$(doc_endpoint_host engineering):$(doc_endpoint_port engineering)"
HR_URL="http://$(doc_endpoint_host hr):$(doc_endpoint_port hr)"
# Host-side URLs: the services are published on loopback only
# (start-services.sh), and the nip.io host that in-sandbox containers
# use is not reachable from the laptop on macOS (it lives inside the
# Podman VM).
ENGINEERING_LOCAL="http://127.0.0.1:$(doc_endpoint_port engineering)"
FINANCE_LOCAL="http://127.0.0.1:$(doc_endpoint_port finance)"
ISSUER_LOCAL="http://127.0.0.1:8080"
# The unauthenticated subject-token minter is served on the issuer's
# loopback-only listener (see start-services.sh).
DEMO_SUBJECT_URL="http://127.0.0.1:${TOKEN_ISSUER_DEMO_HOST_PORT:-8090}"

# Document endpoint as an agent config names it. The scenario scripts go
# through these so the two drivers differ only in their values.
doc_host() { doc_endpoint_host "$1"; }
doc_port() { doc_endpoint_port "$1"; }

# service_curl URL [args...] — an exposed-service URL is directly
# reachable on Podman (plain HTTP to the published gateway port), so
# this is a plain `curl -sS`. The OpenShift driver rewrites it through
# the gateway Route.
service_curl() { curl -sS "$@"; }

# allowed_ips_line — the profile template token for a destination's
# address allowlist. Sandboxes deny RFC 1918 destinations unless the
# resolved address is named.
allowed_ips_line() { printf 'allowed_ips: [%s]' "$(doc_endpoint_ip)"; }

# jwks_url — the issuer's JWKS as a sandbox reaches it.
jwks_url() { printf 'http://%s:8080/.well-known/jwks.json\n' "$ISSUER_EGRESS_HOST"; }

# peer_url HOST PORT — the URL an agent calls a peer at.
peer_url() { printf 'http://%s:%s/\n' "$1" "$2"; }

pre_create_cleanup() {
    podman ps -a --filter "name=$1" -q | xargs -r podman rm -f >/dev/null 2>&1 || true
}

register_sandbox() {
    local id="$1" out
    out="$(TRUST_DOMAIN=openshell.local SPIRE_SERVER_CONTAINER=zt2-spire-server \
        bash "$ROOT/deploy/podman/spire/register-sandbox.sh" "$id" 2>/dev/null)" || return 1
    # grep's exit status would abort the caller under set -e on a
    # non-match; capture-then-parse keeps that a normal empty result.
    grep "SPIFFE ID" <<<"$out" | head -1 || true
    # Block until the entry is in the agent's cache before the first
    # sandbox request: a request racing propagation (10-15 s on a cold or
    # busy host) is refused an identity, and the supervisor can cache that
    # failed grant (seen in the A2A path, #22). A fixed sleep cannot cover
    # that; gating on fetch_svid is not an option either (see its
    # comment). The entry ID is unique per creation, so a recreated entry
    # cannot match an older one's log line.
    local entry_id
    # `|| true`: a failing podman exec must reach the guard below rather
    # than abort the caller silently under set -e and pipefail.
    entry_id="$(podman exec zt2-spire-server /opt/spire/bin/spire-server entry show \
        -socketPath /run/spire/server/private/api.sock \
        -spiffeID "spiffe://openshell.local/openshell/sandbox/$id" 2>/dev/null |
        awk '/^Entry ID/ {print $NF; exit}' || true)"
    if [[ -z "$entry_id" ]]; then
        printf "no SPIRE entry for sandbox %s after registration\n" "$id" >&2
        return 1
    fi
    wait_for_agent_entry "$entry_id"
}

# wait_for_agent_entry ENTRY_ID — wait until the SPIRE agent has synced
# the registration entry. The agent logs `msg="Creating X509-SVID"
# entry_id=<id>` when an entry reaches its in-memory cache (it mints the
# SVID eagerly, before any workload asks), so the log is a readiness
# signal that needs no probe container carrying the sandbox's labels.
#
# Only lines since the current agent process started count: a restarted
# agent rebuilds its cache and logs every entry again, so an older line
# would claim an entry the new process has not synced yet. The match
# assumes SPIRE's default text log format (agent.conf sets no
# log_format); with log_format = "json" it would never match.
wait_for_agent_entry() {
    local entry_id="$1" timeout="${SPIFFE_PROPAGATION_TIMEOUT:-60}"
    local deadline=$((SECONDS + timeout)) started logs
    while (( SECONDS < deadline )); do
        if ! started="$(podman inspect zt2-spire-agent \
            --format '{{.State.StartedAt.Unix}}' 2>/dev/null)" ||
            ! logs="$(podman logs --since "$started" zt2-spire-agent 2>&1)"; then
            printf "SPIRE agent container zt2-spire-agent is unreachable\n" >&2
            return 1
        fi
        if awk -v id="entry_id=$entry_id " \
            'index($0, "msg=\"Creating X509-SVID\"") && index($0, id) {found = 1}
             END {exit !found}' <<<"$logs"; then
            return 0
        fi
        sleep 1
    done
    printf "SPIRE agent did not sync entry %s within %ss\n" "$entry_id" "$timeout" >&2
    return 1
}

# stop_relay NAME — stop the host relay for agent sandbox NAME.
stop_relay() {
    local name="$1"
    local pidfile="$STATE_DIR/relay-$name.pid"
    [[ -f "$pidfile" ]] || return 0
    local pid
    pid="$(cat "$pidfile")"
    # A reused PID must not be signalled: check it is still our relay.
    # Match the name as a whole argument: a prefix match would let
    # `stop_relay alice-a2a` signal `alice-a2a-2`'s relay on PID reuse.
    if kill -0 "$pid" 2>/dev/null &&
        ps -p "$pid" -o command= | grep -qE "forward service $name( |$)"; then
        kill "$pid" >/dev/null 2>&1 || true
    fi
    rm -f "$pidfile"
}

# start_relay NAME TARGET_PORT LOCAL_PORT — publish an agent sandbox's
# port on the host so other sandboxes can reach it through the
# supervisor. Waits until the relay accepts a TCP connection.
start_relay() {
    local name="$1" target="$2" local_port="$3"
    local pidfile="$STATE_DIR/relay-$name.pid"
    stop_relay "$name"
    nohup "${OS[@]}" forward service "$name" --target-port "$target" \
        --local "127.0.0.1:$local_port" \
        >"$STATE_DIR/relay-$name.log" 2>&1 &
    echo $! >"$pidfile"
    # Readiness comes from the relay's own log, never from opening a probe
    # connection: the relay serves one stream per client, and a probe that
    # the sandbox side refuses can leave the first real request wedged.
    for _ in $(seq 1 20); do
        if grep -q "Forwarding" "$STATE_DIR/relay-$name.log" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$(cat "$pidfile")" 2>/dev/null; then
            break
        fi
        sleep 1
    done
    printf "relay %s (%s) did not start on %s\n" \
        "$name" "$target" "$local_port" >&2
    cat "$STATE_DIR/relay-$name.log" >&2 || true
    return 1
}

# publish_a2a_peer NAME TARGET_PORT — make a peer agent reachable for
# A2A. Podman has no native Service, so the host relay is the endpoint.
publish_a2a_peer() {
    start_relay "$1" "$2" "$A2A_PORT"
}

# supervisor_logs ID — print the supervisor container's logs for sandbox
# ID (scenario 3 greps them for the failed token grant).
supervisor_logs() {
    local sup
    sup="$(podman ps -a --filter "label=openshell.ai/sandbox-id=$1" \
        --format '{{.Names}}' | grep supervisor)"
    podman logs "$sup" 2>&1
}

# fetch_svid SPIFFE_ID LABEL... — fetch a JWT-SVID out-of-band. SPIRE
# attributes the fetch to the calling process, so the fetch must run in
# a container carrying the entry's docker label selector. Retries while
# the registration propagates to the agent.
#
# WARNING: the probe container carries the sandbox's labels, and the
# gateway's container watcher treats any container with them as the
# sandbox — when the probe exits, the watcher deletes the real sandbox.
# Only call this once the sandbox is no longer needed.
fetch_svid() {
    local spiffe_id="$1"; shift
    local args=()
    for label in "$@"; do
        args+=(--label "$label")
    done
    local token=""
    for _ in $(seq 1 10); do
        local svid_out
        if svid_out="$(timeout 90 podman run --rm --entrypoint /opt/spire/bin/spire-agent \
            "${args[@]}" \
            -v "${SPIRE_AGENT_SOCKET_HOST_PATH:?}:${SPIRE_AGENT_SOCKET_HOST_PATH}:z" \
            ghcr.io/spiffe/spire-agent:1.12.4 \
            api fetch jwt -socketPath "$SPIRE_AGENT_SOCKET_HOST_PATH" \
            -audience "http://token-issuer.zt-demo.svc:8080" \
            -spiffeID "$spiffe_id" 2>/dev/null)"; then
            token="$(awk '/^\t/ {print $1; exit}' <<<"$svid_out")"
        fi
        if [[ -n "$token" ]]; then
            echo "$token"
            return 0
        fi
        sleep 3
    done
    return 1
}

fetch_gateway_svid() {
    fetch_svid "spiffe://openshell.local/openshell/gateway/demo" "openshell.spiffe-demo=gateway"
}

fetch_supervisor_svid() {
    fetch_svid "spiffe://openshell.local/openshell/sandbox/$1" \
        "openshell.ai/sandbox-id=$1" "openshell.managed=true"
}

# fetch_rogue_svid — register a rogue entry (a validly-signed SVID at a
# SPIFFE path the issuer's supervisor prefix check rejects) and fetch
# it. The entry is registered on purpose on this driver, so SPIRE can
# never "refuse" here: exit codes are 0 (SVID fetched; the issuer must
# reject it) or 2 (indeterminate — registration or fetch failed,
# scenario 5 must FAIL). Exit 1 is reserved for drivers whose
# attestation policy refuses to mint the rogue SVID at all.
fetch_rogue_svid() {
    local spiffe_id="spiffe://openshell.local/rogue/workload/1"
    if ! TRUST_DOMAIN=openshell.local \
        SANDBOX_SPIFFE_ID="$spiffe_id" \
        SPIRE_AGENT_PARENT_ID="spiffe://openshell.local/openshell/spire-agent/demo" \
        SPIRE_SERVER_CONTAINER=zt2-spire-server \
        SANDBOX_SELECTORS="docker:label:zt2.rogue:true" \
        bash "$ROOT/deploy/podman/spire/register-sandbox.sh" "rogue-workload-1" \
        >/dev/null 2>&1; then
        printf "fetch_rogue_svid: indeterminate (registration failed)\n" >&2
        return 2
    fi
    fetch_svid "$spiffe_id" "zt2.rogue=true" && return 0
    printf "fetch_rogue_svid: indeterminate (registration or fetch failed)\n" >&2
    return 2
}
