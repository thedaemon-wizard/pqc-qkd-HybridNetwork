#!/bin/sh
# Checklist row 3.7 (CI job netbird-mlkem): NetBird's experimental ML-KEM pre-shared key, observed between peers of
# its own release. CI only: nothing of NetBird is in this repository, an image the stack runs or the page.
#
#   - the client, NetBird 0.85.0 (2026-12-07), from its release archive netbird_0.85.0_linux_amd64.tar.gz, checked
#     against the SHA-256 below, which is the one the release's netbird_0.85.0_checksums.txt lists and the one GitHub
#     records for the asset. BSD-3-Clause. v0.85.1 (2026-12-11) published desktop-app archives only, no client
#     archive and no images, so 0.85.0 is the latest client a release archive gives; its ML-KEM code
#     (client/internal/pqkem) is the same in both tags.
#   - the combined server (management, signal, relay and STUN), the image netbirdio/netbird-server:0.85.0 pinned by
#     the digest of its image index. AGPL-3.0 (combined/, management/, signal/ and relay/ of the source tree), run
#     here in CI only, unchanged, and not copied anywhere.
#   - the peers' image, Dockerfile.peer: Debian trixie pinned by digest, with wireguard-tools, iproute2, ping and
#     curl from Debian. The client binary is mounted into it read-only at run time, not built into it.
#
# observe.py then runs everything on one Docker network created --internal, and checks what its docstring lists.
#
#   sh tools/netbird-mlkem/ci.sh <work dir> [--github] [--keep]
set -eu
work=${1:?usage: ci.sh <work dir> [--github] [--keep]}
shift
here=$(cd "$(dirname "$0")" && pwd)
archive=netbird_0.85.0_linux_amd64.tar.gz
archive_url=https://github.com/netbirdio/netbird/releases/download/v0.85.0/$archive
archive_sha256=e061e51d3be75af429da4be5c09b969996b60ae9f0aff79546302001becd5197
server_image=netbirdio/netbird-server@sha256:6f387047683150c81cdff0800a1490faf8aa304ba014f1940515e0445baf346a
peer_image=pqcqkd-netbird-peer:ci

mkdir -p "$work/download" "$work/bin"
curl -sSLf --retry 3 -o "$work/download/$archive" "$archive_url"
echo "$archive_sha256  $work/download/$archive" | sha256sum -c -
tar -xzf "$work/download/$archive" -C "$work/bin" netbird
docker pull -q "$server_image"
docker build -q -t "$peer_image" - < "$here/Dockerfile.peer"
python3 -I "$here/observe.py" --netbird "$work/bin/netbird" --server-image "$server_image" \
  --peer-image "$peer_image" --work "$work/run" "$@"
