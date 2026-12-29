# Zero Trust Agents v2

An educational demo showing zero-trust identity for AI agent systems
where **the agent is an OpenShell sandbox**: SPIFFE workload identity on
sandboxes, RFC 8693 token exchange through the OpenShell gateway, and
permission intersection enforced cryptographically at token-mint time.

Successor to [zero-trust-agent-demo](https://github.com/redhat-et/zero-trust-agent-demo)
(v1), which enforced the same property with OPA at request time.

## Scenario matrix

| # | User  | Capability | Target          | Result |
|---|-------|------------|-----------------|--------|
| 1 | Alice | engineering | engineering doc | ✅ |
| 2 | Alice | hr          | engineering doc | ❌ no intersection |
| 3 | —     | engineering | engineering doc | ❌ no delegation |
| 4 | Carol | hr          | hr doc          | ✅ |
| 5 | rogue | —           | any             | ❌ unregistered SPIFFE ID |
| 6 | Alice | engineering | finance doc     | ❌ audience mismatch |

## Quick start (macOS, podman machine)

Requirements: podman (machine running), `openshell` CLI 0.1.8, Go 1.22+,
openssl, curl, python3.

```console
$ make build                             # host binaries
$ deploy/podman/scripts/build-images.sh  # demo container images
$ scripts/setup.sh                       # SPIRE + gateway + services + profiles
$ scripts/scenario1.sh
  ...
$ scripts/teardown.sh
```

The setup script adds one line to the podman VM's `/etc/hosts`
(`token-issuer.zt-demo.svc`); teardown explains how to remove it.

To skip `build-images.sh`, set `TOKEN_ISSUER_IMAGE` and
`DOCUMENT_SERVICE_IMAGE` to the published multi-arch images (see
[the walkthrough's preflight](docs/DEMO_WALKTHROUGH.md#preflight)).

## Quick start (Fedora/RHEL, rootless podman)

Requirements: podman 5.x (rootless, `systemctl --user enable --now
podman.socket`), `openshell` CLI 0.1.8 (rpm from upstream releases), Go
1.22+, openssl, curl, python3, and sudo for one `/etc/hosts` edit.

```console
$ make build                             # host binaries
$ deploy/podman/scripts/build-images.sh  # demo container images
$ scripts/setup.sh                       # SPIRE + gateway + services + profiles
$ scripts/scenario1.sh
  ...
$ scripts/teardown.sh
```

The host OS is detected automatically (`ZT2_HOST_OS` overrides). The
gateway is advertised at its loopback publish and the issuer's `.svc`
alias is a host `/etc/hosts` entry rather than a podman-VM one; the
document-service layout is structurally the same as macOS (published
ports + nip.io + `allowed_ips`, with the host's real IP detected at
setup). See the networking notes in `docs/ARCHITECTURE.md`.

## Quick start (many agents on one server, without a sandbox)

Requirements: RHEL 10 or similar on x86_64, rootless Podman, jq, openssl.
OpenShell isn't needed.

```console
$ cd deploy/quadlets
$ ./setup.sh --trust-domain demo.example.com  # SPIRE + token issuer + Praxis
$ demo/run.sh                                 # five agents, seven checks
```

See `deploy/quadlets/README.md` and `docs/DEMO_WALKTHROUGH_QUADLETS.md`.

## Documentation

- `docs/ARCHITECTURE.md` — components, token flow, claim schema
- `docs/ADR-0001-keycloak-identity-provider.md` — why Keycloak is the IdP and the issuer keeps the exchange
- `docs/DEMO_SCENARIOS.md` — the six scenarios and what each proves
- `docs/LEARNING_GUIDE.md` — guided tour of the security ideas
- `docs/PRODUCTION_RECOMMENDATIONS.md` — from demo to production on OpenShift

Two deployment paths run the same scenarios: Podman (zero-prep, one
host — the quick starts above) and OpenShift/ROSA
(`deploy/openshift/`, the production-representative reference; see
"Running on OpenShift" in `docs/DEMO_SCENARIOS.md`).

## Repository layout

| Path | Contents |
|---|---|
| `token-issuer/` | Go token issuer (subject tokens, RFC 8693 exchanges, SVID verification) |
| `document-service/` | Go protected resource server, one instance per department |
| `deploy/podman/` | SPIRE configs, gateway/services scripts, provider profiles |
| `deploy/quadlets/` | Identity for agents on one Podman server, without a sandbox |
| `deploy/openshift/` | Helm values, manifests, and setup for ROSA/OpenShift |
| `deploy/openshift/keycloak/` | Reproducible Keycloak deployment and realm export |
| `scripts/` | setup, teardown, one script per scenario, and the driver harness |
| `config/users.yaml` | demo users and groups |

Derived from NVIDIA's OpenShell `spiffe-token-exchange-demo` (Apache-2.0)
and the v1 demo's document/user data. License: Apache-2.0.
