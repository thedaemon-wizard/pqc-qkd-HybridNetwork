#!/bin/sh
# Copy the licence terms of a liboqs source tree that a binary built from it has
# to carry.
#
# Usage: liboqs_licences.sh <liboqs-source> <destination>
#
# liboqs's LICENSE.txt says the MIT licence applies to liboqs in general and
# that "the corresponding subfolder contains the license that applies" to the
# third-party code it includes; its README's "License" section lists, besides,
# the files whose terms are stated in the file itself. So this copies:
#
#   - LICENSE.txt and every subfolder's licence file, paths kept
#     (copy_licence_files.sh);
#   - README.md, for that list;
#   - file-notices/<path>: the leading comment of each file the list says
#     carries its own terms and whose terms ask for the notice in a binary's
#     documentation: brg_endian.h (Brian Gladman's terms), KeccakP-1600-AVX2
#     (the CRYPTOGAMS licence) and rand_nist.c (NIST's notice).
#
# Used for the liboqs submodule (services/pqc-validator, services/pqc-tls-demo)
# and for the liboqs 0.8.0 that the oqs-sys crate vendors into rosenpass
# (cargo_crate_licences.sh).
set -eu

SRC=${1:?usage: liboqs_licences.sh <liboqs-source> <destination>}
DEST=${2:?usage: liboqs_licences.sh <liboqs-source> <destination>}
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$SRC" && pwd)

test -f "$SRC/LICENSE.txt" || { echo "FATAL: $SRC has no LICENSE.txt; is it a liboqs tree?" >&2; exit 1; }
sh "$HERE/copy_licence_files.sh" "$SRC" "$DEST"
cp "$SRC/README.md" "$DEST/README.md"

files=$(cd "$SRC" && find src \( -name brg_endian.h -o -name 'KeccakP-1600-AVX2.s' \
        -o -name 'KeccakP-1600-AVX2.S' -o -name rand_nist.c \) -type f | sort)
if [ -z "$files" ]; then
    echo "FATAL: none of the files whose terms liboqs states in the file was found under $SRC/src" >&2
    exit 1
fi
printf '%s\n' "$files" | while IFS= read -r rel; do
    mkdir -p "$DEST/file-notices/$(dirname "$rel")"
    # The comment lines before the first line of code: // and # lines, /* */
    # blocks and blank lines, stopping at a preprocessor directive or code.
    awk '
        inblk { print; if (index($0, "*/")) inblk = 0; next }
        /^[[:space:]]*\/\*/ { print; if (!index($0, "*/")) inblk = 1; next }
        /^[[:space:]]*#[[:space:]]*(include|define|if|ifdef|ifndef|undef|pragma)/ { exit }
        /^[[:space:]]*(\/\/|#)/ { print; next }
        /^[[:space:]]*$/ { print; next }
        { exit }
    ' "$SRC/$rel" > "$DEST/file-notices/$rel"
    if ! grep -qi 'copyright\|nist-developed\|license' "$DEST/file-notices/$rel"; then
        echo "FATAL: the leading comment of $rel no longer carries a notice; read the file" >&2
        exit 1
    fi
done
