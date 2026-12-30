# Identity for agents on one server

This folder sets up SPIRE, the token issuer and
[Praxis](https://github.com/praxis-proxy/praxis) as rootless Podman Quadlets.
Many small agents can then share one server, and each one gets only the rights
that both its user and the agent itself have. There is no sandbox around the
agents. [Architecture](../../docs/ARCHITECTURE.md#agents-without-a-sandbox)
explains the token flow and what a sandbox would add.

```text
network "tarvik"            network "identity-tools"
Agents ─────────▶ Praxis ─────────▶ Services (MCP)
   │                 └────────────▶ Token issuer ──▶ SPIRE key service
   └── socket ──▶ SPIRE agent ────▶ SPIRE server
```

Agents can reach only Praxis. The second network is closed for them.

## Before you start

- A server with RHEL 10 or a similar system, on x86_64. Praxis has no images
  for other machines.
- Podman, `jq` and `openssl`.
- A normal user that owns the agents. Don't use root.

## Set up

```bash
./setup.sh --trust-domain agents.example.com
```

The script builds the token issuer, starts all services and prints the flags
for `tarvik deploy`. You can run it again at any time: it keeps your secrets
and edited files, and restarts services only after a change.

To see it work, run the [demo](../../docs/DEMO_WALKTHROUGH_QUADLETS.md).

## Add agents

You need Tarvik 0.24.0 or later. Its
[Quadlet guide](https://github.com/redhat-et/tarvik/blob/main/docs/quadlet-guide.md)
explains the manifests.

1. Run `tarvik deploy` with the flags from `setup.sh`.
2. Copy the units to `~/.config/containers/systemd/`.
3. Copy `identity/delegations.yaml` to the folder that `setup.sh` printed.
   With `setup.sh --delegations-dir <folder>`, the token issuer reads it
   directly from another folder, for example from a Git checkout. Use a folder
   that holds nothing else: the setup changes the SELinux labels in it.
4. Run `./sync-spire.sh identity/spire-entries.json --prune`. It adds and
   changes agents. With `--prune`, it also deletes agents that aren't in the
   file.
5. Run `systemctl --user daemon-reload` and start the new agents.

When you remove an agent, its rights end with the change of
`delegations.yaml`, even before you run `sync-spire.sh`.

`tarvik deploy` writes no `identity` folder when no agent has an identity. So
to remove the last one, write `delegations: []` to `delegations.yaml` and
`{"entries": []}` to the file for `sync-spire.sh --prune`.

## Change rights and services

All files are in `~/.local/share/agent-identity/`:

| File | Content | After a change |
| --- | --- | --- |
| `rights/users.yaml` | Users and their groups | Nothing to do |
| `delegations/delegations.yaml` | Agents, from `tarvik deploy` | Nothing to do |
| `rights/services.yaml` | Services other than the built-in departments | `systemctl --user restart token-issuer` |
| `praxis/praxis.yaml` and `praxis/policy.yaml` | Routes to the services | `systemctl --user restart praxis` |

A new service needs these parts:

1. A unit in the network `identity-tools`, with a fixed address between
   10.89.90.20 and 10.89.90.127. Praxis remembers a name for 60 seconds, so
   calls by name can hang after a restart.
2. An entry in `services.yaml` with all rights of the service. At least one of
   them must be granted. Users need the rights in `groups`, and agents in
   `capabilities`.
3. A route and a cluster in `praxis.yaml`, and a route in `policy.yaml`. Copy
   the timeouts of the other clusters. Without them, a call can hang after the
   service restarts.

In `policy.yaml`, the service gets a token only if all rights under
`permissions` are granted. For rights that only some agents have, such as
single folders, use `attenuation`. The token then has the granted ones:

```yaml
- delegate:
    plugin: issuer
    config:
      target: s3
      audience: s3
      permissions: []
      subject: caller_workload
      attenuation:
        capabilities: [reports, invoices]
```

## Remove

`./teardown.sh` removes the services and keeps your data. It also keeps the
network `identity-tools` while your own units use it. With
`--delete-data`, it also deletes identities, secrets and your edited files.

## Good to know

- **Restarts:** the SPIRE agent logs in with a certificate, so agents get
  their identity back after a reboot or a long stop. The certificate is valid
  for 10 years.
- **Many agents at once:** when many containers start together, Podman answers
  SPIRE slowly, and some agents need a second try. systemd starts them again.
  In our test with 4 CPUs, 30 agents were ready after 31 seconds.
- **Refused agents:** an agent without the right for its MCP server doesn't
  start, and systemd tries again every 10 seconds. Stop it or give it the
  right, because each try costs CPU time.
- **HTTP:** the services talk over HTTP inside the server. For more than one
  server, you need TLS.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| An agent doesn't start: `Forbidden` | `podman logs token-issuer` shows the user, the agent and the missing right |
| An agent doesn't start: `Unauthorized` | The manifest has no `auth: spiffe` for the MCP server, or `identity` is missing |
| `no identity issued` | Run `sync-spire.sh`. A new entry can take some seconds |
| A changed right has no effect | `podman logs token-issuer` shows `file is not valid`, and the old rights stay until you repair the file |
