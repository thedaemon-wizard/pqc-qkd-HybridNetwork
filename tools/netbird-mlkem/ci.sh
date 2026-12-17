#!/bin/sh
# Checklist row 3.7 (CI job netbird-mlkem): NetBird's experimental ML-KEM pre-shared key, observed between peers of
# its own release. CI only: nothing of NetBird is in this repository, an image the stack runs or the page.
#
#   - the client, NetBird 0.85.1 (released 2026-12-11; its client archives and images followed on 2026-12-12), from
#     its release archive netbird_0.85.1_linux_amd64.tar.gz, checked against the SHA-256 below, which is the one the
#     release's netbird_0.85.1_checksums.txt lists and the one GitHub records for the asset. BSD-3-Clause. Its ML-KEM
#     code (client/internal/pqkem) is 0.85.0's; it installs an idle lazy peer with the configured pre-shared key and
#     keeps the key when the kernel backend clears a peer's endpoint.
#   - the combined server (management, signal, relay and STUN), the image netbirdio/netbird-server:0.85.1 pinned by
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
archive=netbird_0.85.1_linux_amd64.tar.gz
archive_url=https://github.com/netbirdio/netbird/releases/download/v0.85.1/$archive
archive_sha256=968da59cf5b510f9a87f571d5e74ec191d1df768476dd256429fdbf99a62df0c
server_image=netbirdio/netbird-server@sha256:8d678300c3fce70c627a86e44b3878bfc1ed491be21cc2cfb397aaae231fb6d8
peer_image=pqcqkd-netbird-peer:ci

mkdir -p "$work/download" "$work/bin"
curl -sSLf --retry 3 -o "$work/download/$archive" "$archive_url"
echo "$archive_sha256  $work/download/$archive" | sha256sum -c -
tar -xzf "$work/download/$archive" -C "$work/bin" netbird
docker pull -q "$server_image"
docker build -q -t "$peer_image" - < "$here/Dockerfile.peer"
python3 -I "$here/observe.py" --netbird "$work/bin/netbird" --server-image "$server_image" \
  --peer-image "$peer_image" --work "$work/run" "$@"
