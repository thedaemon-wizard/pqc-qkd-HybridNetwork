#!/bin/sh
# Builds libsodium 1.0.23 as a static library from its release tarball and tools/libsodium/harness.c against it, for
# the CI job libsodium (checklist rows 4.4g.40 and 4.4f.34). libsodium is ISC: it is built and run in that job only, and
# nothing of it is copied into this repository, built into an image or the page's bundle.
#
#   sh tools/libsodium/build.sh LIBSODIUM_SOURCE INSTALL_PREFIX OUTPUT_BINARY
#
# The source is the release tarball libsodium-1.0.23.tar.gz that the job checks against its pinned SHA-256, unpacked; it
# carries its generated configure script, so nothing is bootstrapped, and the source is not changed. The library is
# configured with its defaults but no shared library, the default build that crypto_kem_mlkem768_* (new in 1.0.22) and
# crypto_pqsign_* (new in 1.0.23) are part of, and the harness is linked to the static libsodium.a. The installed
# version.h must say 1.0.23 and the header must declare crypto_kem_mlkem768_seed_keypair and
# crypto_kem_mlkem768_enc_deterministic, the two functions the harness needs for the same keys and ciphertexts from the
# same seeds, or the build stops here rather than in a check.
set -eu
[ "$#" -eq 3 ] || { echo "usage: build.sh LIBSODIUM_SOURCE INSTALL_PREFIX OUTPUT_BINARY"; exit 2; }
src=$1
prefix=$2
out=$3
here=$(cd "$(dirname "$0")" && pwd)
jobs=${LIBSODIUM_BUILD_JOBS:-$(nproc)}
log=$prefix/logs
mkdir -p "$log"

cd "$src"
./configure --prefix="$prefix" --disable-shared --enable-static > "$log/configure.log" 2>&1 || { tail -40 "$log/configure.log"; exit 1; }
make -j"$jobs" > "$log/make.log" 2>&1 || { tail -50 "$log/make.log"; exit 1; }
make install > "$log/install.log" 2>&1 || { tail -30 "$log/install.log"; exit 1; }
grep -q '#define SODIUM_VERSION_STRING "1.0.23"' "$prefix/include/sodium/version.h"
for f in crypto_kem_mlkem768_seed_keypair crypto_kem_mlkem768_enc_deterministic crypto_kem_mlkem768_dec; do
  grep -q "$f(" "$prefix/include/sodium/crypto_kem_mlkem768.h" || { echo "crypto_kem_mlkem768.h declares no $f"; exit 1; }
done

"${CC:-cc}" -std=c99 -O2 -Wall -Wextra -Werror -I"$prefix/include" "$here/harness.c" "$prefix/lib/libsodium.a" -o "$out"
echo "built $out against libsodium $(sed -n 's/^#define SODIUM_VERSION_STRING "\(.*\)"$/\1/p' "$prefix/include/sodium/version.h")"
