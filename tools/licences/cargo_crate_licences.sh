#!/bin/sh
# Copy the licence files of everything statically linked into a Rust binary:
# each crate the package's normal dependencies reach on this platform, and the
# Rust standard library.
#
# Usage: cargo_crate_licences.sh <workspace> <package> <destination>
#
# Run in the stage that built the binary, after the build, with the same
# toolchain and Cargo.lock. `cargo tree -e normal,no-proc-macro` lists, for the
# host platform and the package's default features (those `cargo build` used),
# the crates whose code is compiled into the binary: build-dependencies and
# procedural macros run at build time and are left out, as are dev-dependencies
# and crates for other platforms. It answers offline from the registry the build
# filled.
#
# Writes <destination>/CRATES (name, version and declared licence of each),
# <destination>/rust-std/ (the toolchain's copyright notices for the standard
# library and the licence texts they name) and <destination>/<name>-<version>/
# for each registry crate, through copy_licence_files.sh, which fails if a crate
# has no licence file; a crate that vendors liboqs (oqs-sys) also gets the file
# notices liboqs_licences.sh extracts (and see LICENSE-DECLARED below). Crates of the workspace itself are listed
# but not copied: the workspace's own licence files cover them.
set -eu

WS=${1:?usage: cargo_crate_licences.sh <workspace> <package> <destination>}
PKG=${2:?usage: cargo_crate_licences.sh <workspace> <package> <destination>}
DEST=${3:?usage: cargo_crate_licences.sh <workspace> <package> <destination>}
HERE=$(cd "$(dirname "$0")" && pwd)
WS=$(cd "$WS" && pwd)
REGISTRY=${CARGO_HOME:-$HOME/.cargo}/registry/src

mkdir -p "$DEST/rust-std"
SYSDOC=$(rustc --print sysroot)/share/doc/rust
cp "$SYSDOC/COPYRIGHT-library.html" "$DEST/rust-std/"
cp -R "$SYSDOC/licenses" "$DEST/rust-std/licenses"

(cd "$WS" && cargo tree --offline --locked -p "$PKG" -e normal,no-proc-macro \
     --prefix none --format '{p}|{l}') | sed 's/ (\*)$//' | sort -u > "$DEST/CRATES"
test -s "$DEST/CRATES" || { echo "FATAL: cargo tree listed nothing for $PKG" >&2; exit 1; }

count=0
while IFS='|' read -r crate licence; do
    name=${crate%% *}
    rest=${crate#* v}
    version=${rest%% *}
    case $crate in
        *"($WS"*) continue ;;                      # a crate of this workspace
        *"("*) echo "FATAL: $crate is not from the registry; teach this script its source" >&2
               exit 1 ;;
    esac
    dir=$(ls -d "$REGISTRY"/*/"$name-$version" 2>/dev/null | head -n 1)
    if [ -z "$dir" ]; then
        echo "FATAL: $name $version ($licence) is not in $REGISTRY" >&2
        exit 1
    fi
    sh "$HERE/copy_licence_files.sh" "$dir" "$DEST/$name-$version"
    if [ -f "$dir/liboqs/LICENSE.txt" ]; then
        sh "$HERE/liboqs_licences.sh" "$dir/liboqs" "$DEST/$name-$version/liboqs"
    fi
    # A crate whose published package has no licence file of its own, only some
    # in a vendored subfolder (oqs-sys 0.8.0, whose own code is "MIT OR
    # Apache-2.0"), is taken under Apache-2.0 where its licence offers it: that
    # licence asks for its text and no project-specific notice, and the text is
    # rust-std/licenses/Apache-2.0.txt. Any other such crate stops the build.
    if [ -z "$(find "$DEST/$name-$version" -maxdepth 1 -type f)" ]; then
        case " $licence " in
            *" AND "*|*" WITH "*) ;;
            *"Apache-2.0"*)
                printf '%s\n' \
                    "$name $version publishes no licence file of its own. Its Cargo.toml declares:" \
                    "    $licence" \
                    "It is used here under Apache-2.0, whose text is ../rust-std/licenses/Apache-2.0.txt." \
                    > "$DEST/$name-$version/LICENSE-DECLARED"
                ;;
        esac
        if [ ! -f "$DEST/$name-$version/LICENSE-DECLARED" ]; then
            echo "FATAL: $name $version ($licence) has no licence file of its own" >&2
            exit 1
        fi
    fi
    count=$((count + 1))
done < "$DEST/CRATES"
echo "licence files of $count crates and the Rust standard library in $DEST"
