#!/bin/sh
# Build BoringSSL's libcrypto at the commit mtcFromBoringssl.test.ts names, and tools/boringssl-mtc/verify_mtc.c against
# it. Usage: tools/boringssl-mtc/build.sh <work directory>; the verifier is written to <work directory>/verify_mtc.
# Only the crypto target is built (CMake, with Ninja if installed; no Go needed for it). Checklist row 4.4h.69.
# With `bssl` after the work directory it builds BoringSSL's own command-line tool instead (the bssl target, its TLS
# library with it), written to <work directory>/bssl, whose client the CI job mlkem1024x448 runs (row 4.4g.47).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$1
what=${2:-verifier}
case "$what" in verifier|bssl) ;; *) echo "usage: build.sh <work directory> [bssl]"; exit 2 ;; esac
commit=$(sed -n 's/^export const BORINGSSL_COMMIT = "\([0-9a-f]\{40\}\)";$/\1/p' "$here/../../services/webui-frontend/src/lib/pki/mtcFromBoringssl.test.ts")
[ -n "$commit" ] || { echo "no BORINGSSL_COMMIT in mtcFromBoringssl.test.ts"; exit 1; }
mkdir -p "$work"
src="$work/boringssl"
if [ ! -d "$src/.git" ]; then
  git init -q "$src"
  git -C "$src" remote add origin https://github.com/google/boringssl.git
fi
git -C "$src" fetch -q --depth 1 origin "$commit"
git -C "$src" checkout -q --detach "$commit"
[ "$(git -C "$src" rev-parse HEAD)" = "$commit" ] || { echo "BoringSSL is not at $commit"; exit 1; }
# Ninja where it is installed (the CI runner), Makefiles otherwise.
if command -v ninja > /dev/null 2>&1; then gen=Ninja; else gen="Unix Makefiles"; fi
cmake -S "$src" -B "$src/build" -G "$gen" -DCMAKE_BUILD_TYPE=Release > "$work/cmake.log" 2>&1 || { tail -20 "$work/cmake.log"; exit 1; }
if [ "$what" = bssl ]; then
  cmake --build "$src/build" --target bssl --parallel "${BUILD_JOBS:-4}" > "$work/build.log" 2>&1 || { tail -20 "$work/build.log"; exit 1; }
  cp "$src/build/bssl" "$work/bssl"
  echo "built bssl at google/boringssl $commit"
  exit 0
fi
cmake --build "$src/build" --target crypto --parallel "${BUILD_JOBS:-4}" > "$work/build.log" 2>&1 || { tail -20 "$work/build.log"; exit 1; }
# BoringSSL is C++: the verifier is compiled as C and linked with the C++ compiler, which brings its runtime.
cc -O1 -I "$src/include" -c -o "$work/verify_mtc.o" "$here/verify_mtc.c"
c++ -o "$work/verify_mtc" "$work/verify_mtc.o" "$src/build/libcrypto.a" -lpthread
echo "built verify_mtc against google/boringssl $commit"
