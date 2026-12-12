#!/usr/bin/env bash
# Build the v2 service images as multi-arch manifest lists and push them
# to quay.io, so one tag serves amd64 clusters and arm64 hosts alike.
#
# The Containerfiles cross-compile the Go binary on the build host and the
# final stage only copies files, so any host can build every platform
# without emulation. ZT2_PODMAN_CONNECTION builds on a remote podman
# connection instead of the local one; push credentials must then exist
# on that host (`podman --remote --connection NAME login quay.io`).
#
# Usage: build-images.sh [--no-push]
#   --no-push  build the manifest lists locally and stop before pushing
#
# Quay.io supports two-segment paths only: quay.io/<ns>/<repo>.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONNECTION="${ZT2_PODMAN_CONNECTION:-}"
NAMESPACE="${ZT2_QUAY_NS:-panni}"
TAG="${ZT2_IMAGE_TAG:-v2}"
PLATFORMS="${ZT2_IMAGE_PLATFORMS:-linux/amd64,linux/arm64}"

PUSH=1
case "${1:-}" in
    "") ;;
    --no-push) PUSH=0 ;;
    *)
        printf "usage: %s [--no-push]\n" "$0" >&2
        exit 2
        ;;
esac

command -v podman >/dev/null 2>&1 || {
    printf "required command 'podman' not found\n" >&2
    exit 1
}

PODMAN=(podman)
[[ -n "$CONNECTION" ]] && PODMAN=(podman --remote --connection "$CONNECTION")
where="${CONNECTION:-local podman}"

if ! "${PODMAN[@]}" info >/dev/null 2>&1; then
    printf "cannot reach %s (try: podman system connection list)\n" "$where" >&2
    exit 1
fi
if ((PUSH)) && ! "${PODMAN[@]}" login --get-login quay.io >/dev/null 2>&1; then
    printf "no quay.io credentials on %s. Fix:\n  %s login quay.io\n" "$where" "${PODMAN[*]}" >&2
    exit 1
fi

build() {
    local name="$1" containerfile="$2"
    local image="quay.io/${NAMESPACE}/${name}:${TAG}"
    printf '== building %s (%s on %s) ==\n' "$image" "$PLATFORMS" "$where"
    # Start from an empty list: --manifest appends, so a rerun would
    # otherwise stack a second entry per platform onto the old list.
    if "${PODMAN[@]}" manifest exists "$image"; then
        "${PODMAN[@]}" manifest rm "$image" >/dev/null
    elif "${PODMAN[@]}" image exists "$image"; then
        "${PODMAN[@]}" rmi "$image" >/dev/null
    fi
    "${PODMAN[@]}" build --platform "$PLATFORMS" --manifest "$image" \
        -f "$containerfile" "$ROOT"
    if ((PUSH)); then
        "${PODMAN[@]}" manifest push --all "$image" "docker://${image}"
        printf '== pushed %s ==\n' "$image"
    fi
}

build zt2-token-issuer "$ROOT/deploy/podman/Containerfile.token-issuer"
build zt2-document-service "$ROOT/deploy/podman/Containerfile.document-service"
