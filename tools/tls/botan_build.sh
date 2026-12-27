#!/bin/sh
# Builds botan_keylog_server.cpp on a checkout of Botan: a minimized static build of its TLS 1.3 with the post-quantum
# hybrids, ML-KEM, X25519, P-256 and P-384, and the modules named after the output. CI job `enterprise-pki`, whose cache
# key has this file's hash.
# usage: botan_build.sh SOURCE BUILD_DIR OUTPUT [MODULE...]     BUILD_DIR and OUTPUT are absolute
set -eu
here=$(cd "$(dirname "$0")" && pwd); src=$1; build=$2; out=$3; shift 3
modules=tls13,tls13_pqc,ml_kem,x25519,pcurves_secp256r1,pcurves_secp384r1,system_rng,auto_rng,hex
for m in "$@"; do modules="$modules,$m"; done
(cd "$src" && python3 configure.py --minimized-build --enable-modules="$modules" \
  --build-targets=static --disable-shared-library --without-documentation --with-build-dir="$build")
make -C "$src" -f "$build/Makefile" -j"$(nproc)" libs
g++ -std=c++20 -O2 -Wall -Wextra -Werror -I"$build/build/include/public" "$here/botan_keylog_server.cpp" \
  "$build/libbotan-3.a" -pthread -o "$out"
