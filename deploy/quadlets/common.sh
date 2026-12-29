# Shared by the scripts in this folder.
# shellcheck shell=bash disable=SC2034
DATA="${XDG_DATA_HOME:-$HOME/.local/share}/agent-identity"
QUADLETS="${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd"
UNITS="$QUADLETS/agent-identity"
SERVICES="spire-server spire-oidc spire-agent token-issuer praxis"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

die() { echo "Error: $*" >&2; exit 1; }

spire() { # <command...>: spire-server in its container
  podman exec spire-server /opt/spire/bin/spire-server "$@" -socketPath /api/server.sock
}

spire_input() { # the same, with standard input
  podman exec -i spire-server /opt/spire/bin/spire-server "$@" -socketPath /api/server.sock
}

trust_domain() {
  [ -f "$DATA/trust-domain" ] || die "no setup found. Run setup.sh first"
  cat "$DATA/trust-domain"
}
