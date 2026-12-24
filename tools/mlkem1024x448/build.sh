#!/bin/sh
# Builds the two implementations of MLKEM1024X448 (IANA TLS Supported Groups 4591, 0x11EF;
# draft-preussmattsson-tls-mlkem1024-x448) for the CI job mlkem1024x448 (checklist rows 4.4g.44 to 4.4g.47). Neither
# had it in a release when pinned (wolfSSL 5.9.6, 2026-12-20, has it since), so each is built from a commit of its
# master branch, fetched by that commit and checked to be it; nothing of either is committed here, built into an image
# or into the page's bundle.
#
#   sh tools/mlkem1024x448/build.sh WORK_DIR
#
#   OpenSSL (openssl/openssl, Apache-2.0): master at OPENSSL_COMMIT, 2026-12-18, after 18d04d527e (openssl/openssl#33433, merged
#   2026-12-08), which put MLKEM1024X448 in libssl's group table under that name (OpenSSL 3.5's X448MLKEM1024 key
#   exchange, renamed; the old name stays an alias). Its version is "4.2.0-dev". Built with --libdir=lib, no-docs and
#   no-tests into WORK_DIR/openssl, and run from there with LD_LIBRARY_PATH.
#
#   wolfSSL (wolfSSL/wolfssl, GPL-3.0-or-later; CI only): master at WOLFSSL_COMMIT, 2026-12-17, after bd4cf62004
#   (wolfSSL/wolfssl#12420, merged 2026-12-14), which added the group and offers it by default after SecP384r1MLKEM1024.
#   Its version string is still "5.9.4". Built as tools/wolfssl/build.sh builds 5.9.6 for TLS (a static library, TLS 1.3
#   with ML-KEM's hybrids, ML-DSA, the TLS 1.3 secret callback and the keying material exporter), with X448 as well
#   (--enable-curve448), which the group needs, into WORK_DIR/wolfssl; then tools/tls/wolfssl_keylog.c against it with
#   LAB_WOLFSSL_MASTER set to the commit, as WORK_DIR/wolfssl-keylog.
#
# The configure summaries must say each feature the checks need is on, or the build stops here rather than in a check.
set -eu
OPENSSL_COMMIT=3288865622d88a81e97c387b3e2a8d9223969c37
WOLFSSL_COMMIT=dedb56f87ed907d8a94c340ab3d269d7f8b0acf3
[ "$#" -eq 1 ] || { echo "usage: build.sh WORK_DIR"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
work=$1
jobs=${BUILD_JOBS:-$(nproc)}
log=$work/logs
mkdir -p "$log"

fetch() {
  if [ ! -d "$2/.git" ]; then
    git init -q "$2"
    git -C "$2" remote add origin "$1"
  fi
  git -C "$2" fetch -q --depth 1 origin "$3"
  git -C "$2" checkout -q --detach "$3"
  [ "$(git -C "$2" rev-parse HEAD)" = "$3" ] || { echo "$2 is not at $3"; exit 1; }
}

fetch https://github.com/openssl/openssl.git "$work/openssl-src" "$OPENSSL_COMMIT"
cd "$work/openssl-src"
./Configure --prefix="$work/openssl" --libdir=lib no-docs no-tests > "$log/openssl-configure.log" 2>&1 || { tail -30 "$log/openssl-configure.log"; exit 1; }
make -j"$jobs" > "$log/openssl-make.log" 2>&1 || { tail -40 "$log/openssl-make.log"; exit 1; }
make install_sw > "$log/openssl-install.log" 2>&1 || { tail -20 "$log/openssl-install.log"; exit 1; }
grep -q '#define OSSL_TLS_GROUP_ID_MLKEM1024X448 0x11EF' include/internal/tlsgroups.h
LD_LIBRARY_PATH="$work/openssl/lib" "$work/openssl/bin/openssl" list -tls-groups -tls1_3 | tr ':' '\n' | grep -qx MLKEM1024X448

fetch https://github.com/wolfSSL/wolfssl.git "$work/wolfssl-src" "$WOLFSSL_COMMIT"
cd "$work/wolfssl-src"
./autogen.sh > "$log/wolfssl-autogen.log" 2>&1 || { tail -30 "$log/wolfssl-autogen.log"; exit 1; }
./configure --prefix="$work/wolfssl" --enable-static --disable-shared --with-pic \
  --disable-examples --disable-crypttests --disable-benchmark \
  --enable-tls13 --enable-mlkem --enable-mldsa --enable-curve25519 --enable-curve448 --enable-ecc --enable-supportedcurves \
  --enable-sha3 --enable-shake128 --enable-shake256 --enable-keying-material \
  C_EXTRA_FLAGS="-DHAVE_SECRET_CALLBACK" \
  > "$log/wolfssl-configure.log" 2>&1 || { tail -40 "$log/wolfssl-configure.log"; exit 1; }
for feature in "TLS v1.3" "MLKEM" "ML-DSA" "PQ/T hybrids" "CURVE25519" "CURVE448" "ECC" "SHAKE256" "Keying Material Exporter"; do
  grep -qE "^ +\* ${feature}: +yes$" "$log/wolfssl-configure.log" || { echo "wolfSSL's configure: ${feature} is not on"; \
    grep -E "^ +\* " "$log/wolfssl-configure.log"; exit 1; }
done
make -j"$jobs" > "$log/wolfssl-make.log" 2>&1 || { tail -50 "$log/wolfssl-make.log"; exit 1; }
make install > "$log/wolfssl-install.log" 2>&1 || { tail -30 "$log/wolfssl-install.log"; exit 1; }
grep -q 'WOLFSSL_MLKEM1024X448 *= 4591' "$work/wolfssl/include/wolfssl/ssl.h"
grep -q "HAVE_SECRET_CALLBACK" "$work/wolfssl/include/wolfssl/options.h"

gcc -std=c11 -D_DEFAULT_SOURCE -O2 -Wall -Wextra -Werror -DLAB_WOLFSSL_MASTER="\"$WOLFSSL_COMMIT\"" -I"$work/wolfssl/include" \
  "$here/../tls/wolfssl_keylog.c" "$work/wolfssl/lib/libwolfssl.a" -lm -lpthread -o "$work/wolfssl-keylog"
echo "built OpenSSL master $OPENSSL_COMMIT and wolfSSL master $WOLFSSL_COMMIT into $work, $jobs jobs"
