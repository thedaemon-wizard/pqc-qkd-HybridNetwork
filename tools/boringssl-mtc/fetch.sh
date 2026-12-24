#!/bin/sh
# Fetch google/boringssl's crypto/x509/test/mtc at the commit mtcFromBoringssl.test.ts names, file by file from the
# listing files.sha256 (the demo configurations, which carry test-only private keys, are not listed), and check each
# against its SHA-256. Usage: tools/boringssl-mtc/fetch.sh <directory to fill>. Checklist row 4.4h.68.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dest=$1
commit=$(sed -n 's/^export const BORINGSSL_COMMIT = "\([0-9a-f]\{40\}\)";$/\1/p' "$here/../../services/webui-frontend/src/lib/pki/mtcFromBoringssl.test.ts")
[ -n "$commit" ] || { echo "no BORINGSSL_COMMIT in mtcFromBoringssl.test.ts"; exit 1; }
mkdir -p "$dest"
while read -r sum path; do
  mkdir -p "$dest/$(dirname "$path")"
  curl -fsSL --retry 5 --retry-all-errors --proto '=https' -o "$dest/$path" "https://raw.githubusercontent.com/google/boringssl/$commit/crypto/x509/test/mtc/$path"
done < "$here/files.sha256"
(cd "$dest" && sha256sum -c --quiet "$here/files.sha256")
echo "fetched $(wc -l < "$here/files.sha256") files of google/boringssl $commit, each its SHA-256"
