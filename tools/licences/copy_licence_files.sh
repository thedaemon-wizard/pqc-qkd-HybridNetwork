#!/bin/sh
# Copy every licence file of a source tree into a directory, keeping each one's
# path relative to the tree, so that the licence a vendored subfolder carries
# stays next to that subfolder's name.
#
# Usage: copy_licence_files.sh <source-tree> <destination>
#
# A licence file is one whose name starts with LICENSE, LICENCE, COPYING,
# NOTICE, PATENTS, UNLICENSE or COPYRIGHT, in any case, and is not source code
# (license.go, notice.py and the like are left out), or any file in a REUSE-style
# LICENSES/ directory. .git and Go's testdata directories are skipped: neither is
# compiled into anything. The script fails if the tree has no licence file at
# all, so that a component whose licence moved or was renamed stops the image
# build instead of shipping without it.
#
# Used by the image builds (nodes/*/Dockerfile, services/*/Dockerfile) and by
# go_module_licences.sh and cargo_crate_licences.sh beside it. Plain POSIX sh,
# find and grep, so it runs in every builder image here, Debian, Ubuntu or Alpine.
set -eu

SRC=${1:?usage: copy_licence_files.sh <source-tree> <destination>}
DEST=${2:?usage: copy_licence_files.sh <source-tree> <destination>}
SRC=$(cd "$SRC" && pwd)

found=$(cd "$SRC" && find . \( -name .git -o -name testdata -o -name node_modules \) -prune -o -type f \( \
        -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' -o -iname 'notice*' \
        -o -iname 'patents*' -o -iname 'unlicense*' -o -iname 'copyright*' \
        -o -path '*/LICENSES/*' \) -print \
    | grep -viE '\.(go|rs|py|pyc|js|mjs|cjs|ts|tsx|c|h|cc|cpp|hpp|s|java|class|json|toml|ya?ml|sh|pl|rb|in|am|ac|cmake)$' \
    | sort || true)
if [ -z "$found" ]; then
    echo "FATAL: no licence file anywhere under $SRC" >&2
    exit 1
fi
printf '%s\n' "$found" | while IFS= read -r rel; do
    rel=${rel#./}
    mkdir -p "$DEST/$(dirname "$rel")"
    cp "$SRC/$rel" "$DEST/$rel"
done
