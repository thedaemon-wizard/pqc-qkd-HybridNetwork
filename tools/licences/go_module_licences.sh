#!/bin/sh
# Copy the licence files of everything statically linked into a Go binary: each
# module its build information names, and the Go standard library.
#
# Usage: go_module_licences.sh <binary> <destination>
#
# Run in the stage that built the binary, after the build, with the same Go
# toolchain: `go version -m` reads the module list the linker embedded in the
# binary (it survives -trimpath and -ldflags "-w -s"), so the list is what was
# linked, not what go.mod or go.sum allows. Each module's directory comes from
# `go mod download -json`, which answers from the module cache the build filled
# and checks it against go.sum's hash. A module replaced by another (a `=>` line)
# is looked up under its replacement.
#
# Writes <destination>/MODULES (the `go version -m` output), <destination>/go/
# (the toolchain's LICENSE and PATENTS: the standard library is in every Go
# binary) and <destination>/<module path>/ for each module, through
# copy_licence_files.sh, which fails if a module has no licence file.
set -eu

BIN=${1:?usage: go_module_licences.sh <binary> <destination>}
DEST=${2:?usage: go_module_licences.sh <binary> <destination>}
HERE=$(cd "$(dirname "$0")" && pwd)

mkdir -p "$DEST/go"
go version -m "$BIN" > "$DEST/MODULES"
GOROOT=$(go env GOROOT)
cp "$GOROOT/LICENSE" "$DEST/go/LICENSE"
if [ -f "$GOROOT/PATENTS" ]; then cp "$GOROOT/PATENTS" "$DEST/go/PATENTS"; fi

# `dep <path> <version> <sum>`, optionally followed by `=> <path> <version> <sum>`.
# The last module named for each dependency is the one whose code was linked.
modules=$(awk '
    $1 == "dep" { if (p != "") print p, v; p = $2; v = $3; next }
    $1 == "=>"  { p = $2; v = $3; next }
    END         { if (p != "") print p, v }
' "$DEST/MODULES")
if [ -z "$modules" ]; then
    echo "FATAL: $BIN names no module dependencies; is it a Go binary built in module mode?" >&2
    exit 1
fi

count=0
printf '%s\n' "$modules" | {
    while read -r path version; do
        case $version in
            v*) ;;
            *)  echo "FATAL: $path is replaced by a local directory ($version); its licence cannot be looked up" >&2
                exit 1 ;;
        esac
        dir=$(cd / && GOFLAGS=-mod=mod go mod download -json "$path@$version" \
              | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",*$/\1/p')
        if [ -z "$dir" ] || [ ! -d "$dir" ]; then
            echo "FATAL: no module directory for $path@$version" >&2
            exit 1
        fi
        sh "$HERE/copy_licence_files.sh" "$dir" "$DEST/$path"
        count=$((count + 1))
    done
    echo "licence files of $count modules and the Go standard library in $DEST"
}
