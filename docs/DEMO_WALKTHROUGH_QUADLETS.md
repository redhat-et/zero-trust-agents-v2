# Demo walkthrough: agents on one server

Five agents run on one Podman server without a sandbox. The demo shows that
each one gets only the rights that both its user and the agent have. It needs
no model and no API key: a small program plays the model.

## Run it

You need a server without other agents, prepared as described in
[Identity for agents on one server](../deploy/quadlets/README.md).

```bash
cd deploy/quadlets
./setup.sh --trust-domain demo.example.com
demo/run.sh
```

The first run takes a few minutes, because it builds and downloads the images.
Then you see:

```text
PASS  alice-finance reads a document of finance
PASS  carol-hr reads a document of hr
PASS  alice-hr is refused: the agent may use hr, but Alice isn't in hr
PASS  alice-engineering is refused: Alice is in finance, but the agent may not use it
PASS  nobody-finance is refused: it has no identity
PASS  An agent can't reach a service without Praxis
PASS  A service refuses the identity of an agent
```

After that, the demo prints the decisions from the log of the token issuer.

## What each check proves

| Check | What stops the agent |
| --- | --- |
| `alice-finance` | Nothing: Alice is in finance, and the agent may use finance |
| `carol-hr` | Nothing: Carol is in hr, and the agent may use hr |
| `alice-hr` | The rights of the user. An agent never has more rights than its user |
| `alice-engineering` | The rights of the agent. It may do less than its user |
| `nobody-finance` | Praxis, because the agent can't prove who it is |
| Call without Praxis | The network. Agents can't reach the services directly |
| Call with the agent's identity | The service. It accepts only tokens from the token issuer |

## Change a right while an agent runs

1. Ask the agent for a document:

   ```bash
   podman exec alice-finance tarvik ask "Read a document"
   ```

2. Open `~/.local/share/agent-identity/rights/users.yaml` and remove `finance`
   from the groups of Alice.
3. Ask again. The tool now fails with `Forbidden`.
4. Add `finance` again and ask once more. It works, and nothing was restarted.

## Clean up

The cleanup stops if there are other agents than those of the demo.

```bash
demo/run.sh --cleanup
./teardown.sh --delete-data
```
