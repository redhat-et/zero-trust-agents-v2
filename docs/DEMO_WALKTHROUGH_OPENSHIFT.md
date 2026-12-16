# OpenShift walkthrough

A hands-on walkthrough of running the demo on OpenShift: what the driver
changes, what `setup.sh` builds in the cluster, how a sandbox and its SVID
appear, and which addresses a scenario uses from the laptop versus from
inside a sandbox. It complements `docs/DEMO_WALKTHROUGH.md` (the runtime
model, which is identical) and `docs/DEMO_WALKTHROUGH_A2A.md` (the
agent-to-agent layer).

Status: verified on ROSA 4.22 (amd64), 2026-11-18. Scenarios 1–6 and
12–14 pass under `ZT2_DRIVER=openshift` with Keycloak as the identity
provider; 11 and 15 remain blocked by the upstream exposure limitation
described below, even with DocsClaw 0.21.0 (now Tarvik).

## The driver abstraction

The scenario scripts are driver-neutral. Everything backend-specific lives
in `scripts/drivers/lib-${ZT2_DRIVER}.sh`, and `setup.sh` writes the values
the driver needs into `$STATE_DIR/openshift.env`.

```bash
deploy/openshift/build-images.sh        # build and push the v2 images
ZT2_DRIVER=openshift deploy/openshift/setup.sh
ZT2_DRIVER=openshift scripts/scenario1.sh
```

| Concern | Podman driver | OpenShift driver |
| ------- | ------------- | ---------------- |
| Gateway address | `127.0.0.1:18083` | `https://<gateway Route>` |
| Sandbox lifecycle | container plus supervisor | Agent Sandbox CR plus supervisor pod |
| Workload identity | SPIRE entry per sandbox | ClusterSPIFFEID via pod attestation |
| Workspace | `/workspace` | `/sandbox` (a PVC) |
| Host-side access | published loopback ports | `oc port-forward` on the `191xx` block |

## What `setup.sh` creates

The script is idempotent and runs in eight phases. On a fresh cluster it
takes several minutes.

| Phase | Creates |
| ----- | ------- |
| 1 | SPIRE: CRDs, server, agents, OIDC discovery, SPIFFE CSI driver |
| 2 | Agent Sandbox controller and the `sandboxes.agents.x-k8s.io` CRD |
| 3 | OpenShell gateway StatefulSet, its `openshell` namespace and a TLS-passthrough Route |
| 4 | Token issuer (with a `spiffe-helper` sidecar) and five document services, plus a default-deny NetworkPolicy |
| 5 | Keycloak, the `zt` realm, and the per-user login clients (see below) |
| 6 | A `oc port-forward` to Keycloak for laptop-side token acquisition |
| 7 | Gateway registration (`--local` mTLS with the chart's client bundle) and the profiles |
| 8 | A smoke provider for Alice using a Keycloak subject token, then `openshift.env` |

## Identity provider: Keycloak

Keycloak issues the user subject token; the token issuer still performs
both exchange hops (ADR-0001). The realm and its clients are a JSON
export, so a temporary cluster is reproducible:

```bash
deploy/openshift/keycloak/setup-keycloak.sh --with-spiffe  # deploy + import realm
deploy/openshift/keycloak/verify-keycloak.sh               # CVE flag + login checks
```

`setup.sh` passes `--with-spiffe`, which makes Keycloak trust the SPIRE CA
for the SPIFFE identity provider; pass it on a standalone rerun too, or the
run removes that trust and restarts Keycloak. An unchanged rerun leaves the
Keycloak pod, and the `18082` forward bound to it, in place.

The realm is imported once per `keycloak-data` PVC. To pick up a changed
export, `setup-keycloak.sh --reset` deletes that PVC and re-imports. This
is destructive: it discards every realm change made since the import,
users and groups included, so run it only when those changes should go.

The server image is pinned by its multi-arch index digest:
`setup-keycloak.sh` deploys `image@digest`, so upstream re-pushes of the
tag never change what runs; it only notes when the tag has moved. Every
available image bundles an OpenJDK affected by CVE-2026-114938, so the
deployment sets `JAVA_OPTS_APPEND=-XX:-UseBASE64Intrinsics` and setup
fails unless the running JVM reports `UseBASE64Intrinsics = false`. The
canonical issuer is the in-cluster Service,
`http://keycloak.zt-demo.svc:8080/realms/zt`; `setup.sh` keeps a loopback
forward on `18082` for password-grant token acquisition, so the laptop
needs no Route. Set `ZT2_KEYCLOAK_ROUTE=1` to expose the realm (and the
admin console) through an edge Route.

The namespaces are `openshell` (gateway), `zt-demo` (issuer and document
services) and `zt2-sandboxes` (sandboxes). Sandboxes deliberately do not
live beside the gateway: the gateway's ClusterSPIFFEID is scoped to its
namespace, and co-locating them would hand every sandbox a gateway-prefix
SVID.

## Cluster topology

```mermaid
flowchart TB
    subgraph OPEN["openshell"]
        RT["Route zt2-gateway<br/>TLS passthrough"]
        GW["gateway StatefulSet"]
        RT --> GW
    end
    subgraph ZTD["zt-demo"]
        TI["token issuer + helper"]
        DS["document services"]
    end
    subgraph ZTS["zt2-sandboxes"]
        SUP["supervisor"]
        AG["agent container"]
        PVC["workspace PVC<br/>/sandbox"]
        SUP --> AG
        PVC --- AG
    end
    subgraph SP["spire / spire-system"]
        SRV["SPIRE server"]
        AGENT["SPIRE agents"]
        CSI["SPIFFE CSI driver"]
        AGENT --> SRV
    end

    SUP -->|"gRPC"| GW
    SUP -->|"FQDN"| TI
    SUP -->|"FQDN"| DS
    CSI -->|"Workload API socket"| SUP
```

Every sandbox request leaves through its supervisor, which is why the
gateway and the services only ever see the supervisor's address, not the
agent's.

## Identity in the cluster

There is no `register-sandbox.sh` on Kubernetes. The SPIFFE CSI driver
mounts the Workload API socket into the supervisor, and a ClusterSPIFFEID
mints the identity from pod attestation. The sandbox and its supervisor
resolve to the same SPIFFE ID, `spiffe://openshell.local/openshell/sandbox/<id>`;
only the supervisor mounts the socket, which is what lets it fetch tokens.

The gateway's own SVID is fetched for scenarios 2 and 6 by a helper pod
that runs as the gateway's ServiceAccount, so the identity is attested the
same way any workload's is.

## Addresses: laptop versus sandbox

A single scenario uses both, and mixing them up is the most common
mistake. The laptop reaches services through port-forwards; a sandbox
reaches them through cluster DNS.

| Destination | From the laptop | From inside a sandbox |
| ----------- | --------------- | --------------------- |
| Token issuer | `http://127.0.0.1:19180` | `http://token-issuer.zt-demo.svc.cluster.local:8080` |
| Document service | `http://127.0.0.1:19101` (engineering), `:19102` (finance) | `http://document-<dept>.zt-demo.svc.cluster.local:8080` |
| Subject-token minter | `http://127.0.0.1:18090` | not reachable; the listener is port-forward only |
| Gateway (CLI) | `https://<gateway Route>` | `https://openshell.openshell.svc.cluster.local:8080` |

Two rules follow from this:

- **Full FQDNs inside sandboxes.** The sandbox resolver has no search
  domains, so short `.svc` names do not resolve.
- **Distinct host ports.** The OpenShift driver uses its own block
  (`19180`, `19101`, `19102`) so a laptop that is also running the Podman
  demo cannot silently route a scenario into the wrong stack.

```mermaid
flowchart LR
    subgraph L["laptop"]
        SC["scenario script"]
    end
    subgraph PF["oc port-forward"]
        P1["19180 issuer"]
        P2["19101 / 19102 documents"]
        P3["18090 minter"]
    end
    subgraph CL["cluster"]
        TI["token-issuer.zt-demo.svc"]
        DS["document-*.zt-demo.svc"]
    end
    subgraph SB["sandbox"]
        CURL["curl / tarvik"]
    end

    SC --> P1 --> TI
    SC --> P2 --> DS
    SC --> P3
    CURL -->|"full FQDN"| TI
    CURL -->|"full FQDN"| DS
```

## The JWKS path

The token issuer publishes `/.well-known/jwks.json` on its main listener.
Two consumers reach it differently:

- Document services fetch it via `ACCESS_TOKEN_JWKS_URL`, the short
  `http://token-issuer.zt-demo.svc:8080/.well-known/jwks.json` (same
  namespace, search domain applies).
- Agent B fetches it through its own supervisor, so its profile names the
  `…/.well-known/jwks.json` FQDN as a read-only endpoint. Agent B's
  `inbound_auth.issuer` stays the literal `http://token-issuer.zt-demo.svc:8080`
  because the issuer claim must match exactly.

## The workspace path

The Kubernetes driver mounts the sandbox's writable workspace PVC at
`/sandbox`. The image's `/workspace` is the read-only container rootfs, so
anything written there fails with `EACCES` while `/sandbox` succeeds.

```text
uid=1000870000 …            # SCC-assigned, not the image's 1001
touch /tmp/x      → OK
touch /sandbox/x  → OK
touch /workspace/x → Permission denied
```

The driver therefore reports `WORKSPACE_DIR=/sandbox`, and the harness
uploads agent configs there, runs `tarvik serve --config-dir
/sandbox/agent`, and renders `tools.workspace` to the same value. A
follow-up to make `/sandbox` exist in the image (so both drivers can use
one path) is tracked in `redhat-et/tarvik#130`.

## Exposed services and how to call them

`service expose` returns a URL, but not one you can dial as written:

```text
URL: https://default--eng-analyst--agent.openshell.localhost/
```

That is a `*.openshell.localhost` authority with no port and no Route. It
is not resolvable from the laptop (nothing listens on `127.0.0.1:443`) and
not resolvable inside a sandbox either.

The working form from the laptop is the gateway Route with the service
authority as `Host`. The router selects the Route by SNI, then the gateway
routes by HTTP authority:

```bash
curl -k -H 'Host: default--eng-analyst--agent.openshell.localhost' \
  https://<gateway Route>/health
```

```mermaid
flowchart TB
    L["laptop: curl -k<br/>Host: the service authority"] -->|"SNI = Route host"| R["OpenShift router"]
    R -->|"TLS passthrough"| G["gateway :8080"]
    G -->|"routes by Host authority"| S["sandbox service :8000"]
    SA["sandbox: dials the authority on 443"] -->|"policy DNS NXDOMAIN<br/>198.18.0.2 denied"| X["refused by the supervisor"]
```

Scenarios use the driver helper `service_curl`, which does exactly this.
That is what lets scenario 13 (`401 missing_token`) and scenario 14
(`403 invalid_audience`) pass on OpenShift.

From inside a sandbox the same call is refused. The supervisor's policy
DNS forwards `*.openshell.localhost` upstream, which answers NXDOMAIN, and
the synthetic address it stages is then denied:

```text
DENIED default--eng-analyst--agent.openshell.localhost [reason:policy_dns_upstream_no_data]
DENIED /usr/bin/curl(0) -> 198.18.0.2:443 [reason:transparent_tcp_policy_denied]
```

On Podman the same class of problem is solved with a host-published relay
(`openshell forward`). The OpenShift driver's `start_relay` is a no-op and
there is no in-cluster equivalent, so scenarios 11 and 15 — which need
A to reach B — cannot run yet. This is recorded as a gap, not worked
around. Scenario 12 does not need A to reach B: its undeclared hr peer is
denied by A's supervisor before egress, so it runs and passes.

### Why the gateway Route cannot be A's in-cluster path

A 2026-11-12 probe tried the two forms that would keep the gateway in the
east–west path. Both are blocked upstream, not in Tarvik:

- **Gateway Route + `Host: <authority>`:** works from a plain pod (`200`
  via `54.164.165.249`), but the same hostname also resolves to
  `32.193.255.39`, which blackholes. The supervisor mapped both addresses
  and attempted the dead one, so the sandbox call timed out after 15 s.
- **Gateway Service `:8080` + `Host: <authority>`:** reachable from a
  plain pod (`404` for a stale authority). From a sandbox the supervisor
  logs `ALLOWED … [engine:opa]` and then `NET:FAIL`; the client sees a
  certificate from `CN=OpenShell Sandbox CA` (the supervisor terminates
  TLS) followed by `SSL_ERROR_SYSCALL`. The supervisor cannot verify the
  gateway's self-signed chart certificate on the upstream leg.

A Tarvik `host_header` option would therefore be necessary but not
sufficient: the application never controls that upstream TLS handshake.
`tls: passthrough` would skip the MITM but also disables the L7
inspection that injects A's minted token; `allow_uninspected_credentials`
governs credential handling, not upstream TLS trust.

The TLS diagnosis above is a **0.1.6** result. On 0.1.8 the gateway CA can
be handed to supervisors through
`supervisor.network.additionalCaConfigMapName`;
`deploy/openshift/setup.sh` now creates that ConfigMap and sets the value,
and an inspected egress to the gateway Route completes
(`OCSF NET:OPEN ALLOWED … engine:opa` followed by a real HTTP response).

Trust is not the only blocker. **A2A scenarios 11 and 15 still do not run
on OpenShift.** The native headless Service (`spec.service: true`)
publishes the boundary port 5500 on the workload pod, and the app port is
bound inside the sandbox's isolated network namespace, so
`default--<sandbox>.zt2-sandboxes.svc.cluster.local:8000` never answers.
The 0.1.8 supervisor app listener starts and presents an operator
certificate, but refuses the request with `DENIED unknown [reason:App
listener unknown or expired SNI route]`, because route discovery is not
deployed. Run scenarios 11 and 15 on the Podman driver. The OpenShift demo
covers the north–south path (scenarios 13 and 14) and the deny in scenario
12.

## Images

Both images are multi-arch manifest lists (amd64 and arm64), so each
node or host pulls the build for its own architecture.

| Image | How it is produced |
| ----- | ------------------ |
| `quay.io/panni/zt2-{token-issuer,document-service}:v2` | `deploy/openshift/build-images.sh` (multi-arch index) |
| Tarvik agent image | `ghcr.io/redhat-et/tarvik:0.22.0-openshell` (published multi-arch index) |

Use the `-openshell` variant, not the default Tarvik image: the
OpenShell build adds `tar` (needed by `sandbox upload`) and the
`/sandbox` workspace the Kubernetes driver mounts. `TARVIK_IMAGE`
overrides it for a local build.

## Running the scenarios

Start with the base six; they are the entry condition for everything else.

```bash
ZT2_DRIVER=openshift scripts/scenario1.sh    # ... through scenario6.sh
ZT2_DRIVER=openshift scripts/scenario13.sh
ZT2_DRIVER=openshift scripts/scenario14.sh
```

Scenarios 11 and 12 need `LLM_API_KEY`, `LLM_BASE_URL` and `LLM_MODEL` and
exit 2 without them; 13, 14 and 15 run without a model. For the MaaS
endpoint, `LLM_BASE_URL` must include `/v1`: Tarvik appends
`/chat/completions`, so a base without `/v1` gets a 503 from the gateway.
For other OpenAI-compatible endpoints, use the base path the provider
documents.

Two behaviours differ from Podman and are expected, not failures:

- Scenario 5 passes because SPIRE refuses to mint the rogue identity at
  all, which is stronger than the issuer-side 401 on Podman.
- Scenario 6 would silently reach a running Podman demo if the two drivers
  shared host ports; the `191xx` block exists to prevent that.

## Running on a ZTVP hub

The driver can run on a hub built by the
[Zero Trust Validated Pattern](https://github.com/validatedpatterns/layered-zero-trust)
(ZTVP). It then uses the pattern's SPIRE and Keycloak instead of installing
its own.

| | Standalone | ZTVP hub |
| --- | --- | --- |
| SPIRE | Helm chart, trust domain `openshell.local` | ZTWIM operator, trust domain `apps.<cluster domain>` |
| Keycloak | Upstream image in `zt-demo`, HTTP | RHBK in `keycloak-system`, HTTPS with a service-CA certificate |
| Realm `zt` | Imported by `setup-keycloak.sh` | Imported by the pattern's `zt-agents-identity` chart |
| Demo passwords | Same as the username | Generated in Vault, synced by External Secrets |
| Gateway identity | Path prefix `ns/openshell/sa/` | Exact ID `ns/openshell/sa/openshell` |

Prerequisites on the pattern side:

1. The `zt-agents-identity` application is enabled in `values-hub.yaml`
   and Argo shows it Synced/Healthy.
2. The `zt-agents-users` secret is in the pattern's secrets file and
   loaded with `./pattern.sh make load-secrets`.

Then run setup with `--ztvp`:

```sh
deploy/openshift/setup.sh --ztvp
deploy/openshift/keycloak/verify-keycloak.sh
deploy/openshift/keycloak/verify-spiffe-auth.sh
```

Setup fails early, naming what is missing, if the app or the secret is
absent or if `zt-demo` cannot reach Keycloak or SPIRE's discovery service.
It records ZTVP mode in the state file, so the scenarios and the verify
scripts pick it up without flags. In ZTVP mode setup deploys the `:ztvp`
images by default, because the published `:v2` issuer predates ZTVP
support; set `ZT2_IMAGE_TAG` to override.

`verify-keycloak.sh` prints a `WARN` instead of failing when the RHBK JVM
runs without the CVE-2026-114938 mitigation. The Keycloak CR belongs to the
pattern, so the flag has to be set there.

Keycloak imports a realm only once. To apply a changed realm definition,
delete realm `zt` in the Keycloak admin console, then delete the
`zt-realm-import` KeycloakRealmImport in `keycloak-system` and let Argo
recreate it.

`teardown.sh` detects a ZTVP hub from the cluster and then removes only
what the driver created. It never
touches SPIRE, the ClusterSPIFFEID CRD or Keycloak, even with `--all`.
Preview it with `teardown.sh --all --dry-run`.

## Troubleshooting

| Symptom | Cause | Fix |
| ------- | ----- | --- |
| Sandbox stuck in `ConfigurationPending` | `openshell-client-tls` missing in `zt2-sandboxes` | Re-run `setup.sh`; it copies the secret |
| Sandbox pod `Init:ImagePullBackOff`, `unauthorized` | Private image and no pull secret in `zt2-sandboxes` | Make the repo public or add a pull secret |
| `Exec format error` spawning `sleep` | Arm64 or mislabeled image on an amd64 node | Rebuild for amd64 and use a fresh tag |
| `tarvik serve` cannot write its log | Workspace path is `/workspace`, which is read-only | Use `/sandbox` (`WORKSPACE_DIR`) |
| Scenario sees a stale image after a rebuild | `if_not_present` pull policy on the node | Push a new tag |
| Scenario 6 reaches the wrong stack | OpenShift and Podman share a host port | Use the `191xx` block; bind `--address 127.0.0.1` |
| `401` at every exchange just after a rollout | Issuer still waiting for `SPIRE_JWKS_CA_FILE` | Wait a few seconds; it retries for 30 s |
| `auth error`/`transport error` from the CLI | Wrong Route host, or stale mTLS bundle | Check `openshift.env`; re-run `setup.sh` |
| Exposed URL unreachable | It is a `.openshell.localhost` authority | Use the Route with a `Host` header |

## Teardown

```bash
deploy/openshift/teardown.sh          # releases, namespaces, CLI state
deploy/openshift/teardown.sh --all    # also CRDs and agent-sandbox-system
```

For a short-lived cluster, expiry is the teardown.

## Next steps

- Run scenarios 1–6 first; a failure there is a cluster or image problem,
  not a policy result.
- Use `docs/DEMO_WALKTHROUGH_A2A.md` for the agent layer, and
  `docs/DEMO_SCENARIOS.md` for the per-scenario teaching points.
- Track the in-cluster A2A exposure gap before promising scenarios 11 and
  15 on Kubernetes.
