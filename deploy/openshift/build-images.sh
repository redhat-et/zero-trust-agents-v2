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
# ZT2_IMAGE_PLATFORMS (default linux/amd64,linux/arm64) picks the
# platforms to rebuild; the published entries for any other platform are
# kept, so rebuilding one architecture never drops another from the tag.
# If the published list cannot be read, the script stops before pushing;
# ZT2_IMAGE_FRESH=1 starts an empty list (first push to a new repository).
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

for cmd in podman jq; do
    command -v "$cmd" >/dev/null 2>&1 || {
        printf "required command '%s' not found\n" "$cmd" >&2
        exit 1
    }
done
# os/arch of each platform built (variant dropped), as ",os/arch,...,".
built=",$(sed -E 's#(^|,)([^/,]+/[^/,]+)/[^,]*#\1\2#g' <<<"$PLATFORMS"),"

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

# Start the local list from the published one, minus the platforms this
# run builds: --manifest appends, so a stale local list would stack a
# second entry per platform, and an empty one would drop the platforms
# not rebuilt (ZT2_IMAGE_PLATFORMS=linux/arm64 must keep amd64 in :v2).
seed_list() {
    local image="$1" digest platform
    if "${PODMAN[@]}" manifest exists "$image"; then
        "${PODMAN[@]}" manifest rm "$image" >/dev/null
    elif "${PODMAN[@]}" image exists "$image"; then
        "${PODMAN[@]}" rmi "$image" >/dev/null
    fi
    if [[ "${ZT2_IMAGE_FRESH:-0}" == "1" ]]; then
        printf "ZT2_IMAGE_FRESH=1: the list holds only %s\n" "$PLATFORMS" >&2
        return 0
    fi
    local err
    if ! err="$("${PODMAN[@]}" manifest create --all "$image" "docker://${image}" 2>&1 >/dev/null)"; then
        # Only a registry's "no such tag/repository" answer means there is
        # nothing to keep. Any other error (network, auth) could hide a
        # published list, and pushing without it would drop its platforms.
        if grep -qiE 'manifest unknown|name unknown' <<<"$err"; then
            printf "no published %s; the list holds only %s\n" "$image" "$PLATFORMS" >&2
            return 0
        fi
        printf "cannot read the published %s:\n  %s\n" "$image" "$(tail -1 <<<"$err")" >&2
        if ((PUSH)); then
            printf "Not pushing: it could drop the platforms not rebuilt. For the first\npush to a new repository (quay.io answers 'unauthorized'), set ZT2_IMAGE_FRESH=1.\n" >&2
            exit 1
        fi
        printf "continuing without it (--no-push)\n" >&2
    fi
    "${PODMAN[@]}" manifest inspect "$image" |
        jq -r '.manifests[] | "\(.digest) \(.platform.os)/\(.platform.architecture)"' |
        while read -r digest platform; do
            if [[ "$built" == *",${platform},"* ]]; then
                "${PODMAN[@]}" manifest remove "$image" "$digest" >/dev/null
            else
                printf "keeping the published %s entry\n" "$platform"
            fi
        done
}

build() {
    local name="$1" containerfile="$2"
    local image="quay.io/${NAMESPACE}/${name}:${TAG}"
    printf '== building %s (%s on %s) ==\n' "$image" "$PLATFORMS" "$where"
    seed_list "$image"
    "${PODMAN[@]}" build --platform "$PLATFORMS" --manifest "$image" \
        -f "$containerfile" "$ROOT"
    if ((PUSH)); then
        "${PODMAN[@]}" manifest push --all "$image" "docker://${image}"
        printf '== pushed %s ==\n' "$image"
    fi
}

build zt2-token-issuer "$ROOT/deploy/podman/Containerfile.token-issuer"
build zt2-document-service "$ROOT/deploy/podman/Containerfile.document-service"
