#!/bin/sh
# Fetch google/boringssl's crypto/x509/test/mtc at the commit mtcFromBoringssl.test.ts names, the files of the
# listing files.sha256 (the demo configurations, which carry test-only private keys, are not listed), and check each
# against its SHA-256. Usage: tools/boringssl-mtc/fetch.sh <directory to fill>. Checklist row 4.4h.68.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dest=$1
commit=$(sed -n 's/^export const BORINGSSL_COMMIT = "\([0-9a-f]\{40\}\)";$/\1/p' "$here/../../services/webui-frontend/src/lib/pki/mtcFromBoringssl.test.ts")
[ -n "$commit" ] || { echo "no BORINGSSL_COMMIT in mtcFromBoringssl.test.ts"; exit 1; }
mkdir -p "$dest"
# One commit without its blobs, then the listed files in one request: 56 single downloads were often answered 503.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git init -q "$tmp"
git -C "$tmp" remote add origin https://github.com/google/boringssl
get() {
  git -C "$tmp" fetch -q --depth 1 --filter=blob:none origin "$commit" &&
    sed 's|^[0-9a-f]*  |crypto/x509/test/mtc/|' "$here/files.sha256" |
    git -C "$tmp" checkout -q "$commit" --pathspec-from-file=-
}
get || { sleep 20; get; } || { sleep 60; get; }
cp -R "$tmp/crypto/x509/test/mtc/." "$dest/"
(cd "$dest" && sha256sum -c --quiet "$here/files.sha256")
echo "fetched $(wc -l < "$here/files.sha256") files of google/boringssl $commit, each its SHA-256"
