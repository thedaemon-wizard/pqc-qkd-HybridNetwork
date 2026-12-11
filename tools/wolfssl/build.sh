#!/bin/sh
# Builds wolfSSL 5.9.4 for the CI job wolfssl (checklist rows 4.4g.30, 4.4g.31, 4.4f.27 and 4.4h.93). wolfSSL is
# GPL-3.0-or-later: it is built and run in that job only, and nothing of it is copied into this repository, built into
# an image or the page's bundle.
#
#   sh tools/wolfssl/build.sh WOLFSSL_SOURCE INSTALL_PREFIX
#
# The source is the release archive the job checks against its pinned SHA-256, unpacked; it carries no generated
# configure script, so it is bootstrapped with its own autogen.sh (autoconf, automake and libtool, which the runner
# has). wolfSSL is built as a static library, its tests, benchmarks and examples left out, with what the job's checks
# call: TLS 1.3 with ML-KEM's hybrids (on by default) and ML-DSA, X25519 and the NIST curves, the TLS 1.3 secret
# callback (HAVE_SECRET_CALLBACK, through which tools/tls/wolfssl_keylog.c writes its key log; the configure option
# --enable-keylog-export would also define SHOW_SECRETS and write a file of its own), the keying material exporter
# (without it wolfSSL derives no exporter secret, so it would log none), PKCS #7 / CMS, whose SignedData has ML-DSA from
# 5.9.4 on (RFC 9882), and CRLs with certificate generation, which wc_MakeCRL_ex and wc_SignCRL_ex2 (5.9.4: a CRL signed
# with a post-quantum key) both need. The configure summary must say each of them is on, or the build stops here rather
# than in a check. The source is not changed.
set -eu
[ "$#" -eq 2 ] || { echo "usage: build.sh WOLFSSL_SOURCE INSTALL_PREFIX"; exit 2; }
wolfssl=$1
prefix=$2
jobs=${WOLFSSL_BUILD_JOBS:-$(nproc)}
log=$prefix/logs
mkdir -p "$log"

cd "$wolfssl"
./autogen.sh > "$log/wolfssl-autogen.log" 2>&1 || { tail -30 "$log/wolfssl-autogen.log"; exit 1; }
./configure --prefix="$prefix" --enable-static --disable-shared \
  --disable-examples --disable-crypttests --disable-benchmark \
  --enable-tls13 --enable-mlkem --enable-mldsa --enable-curve25519 --enable-ecc --enable-supportedcurves \
  --enable-sha3 --enable-shake128 --enable-shake256 --enable-keying-material \
  --enable-pkcs7 --enable-crl --enable-certgen \
  C_EXTRA_FLAGS="-DHAVE_SECRET_CALLBACK" \
  > "$log/wolfssl-configure.log" 2>&1 || { tail -40 "$log/wolfssl-configure.log"; exit 1; }
for feature in "TLS v1.3" "MLKEM" "ML-DSA" "PQ/T hybrids" "CURVE25519" "ECC" "SHAKE256" "Keying Material Exporter" \
  "PKCS#7" "CRL" "certgen"; do
  grep -qE "^ +\* ${feature}: +yes$" "$log/wolfssl-configure.log" || { echo "wolfSSL's configure: ${feature} is not on"; \
    grep -E "^ +\* " "$log/wolfssl-configure.log"; exit 1; }
done
make -j"$jobs" > "$log/wolfssl-make.log" 2>&1 || { tail -50 "$log/wolfssl-make.log"; exit 1; }
make install > "$log/wolfssl-install.log" 2>&1 || { tail -30 "$log/wolfssl-install.log"; exit 1; }
grep -q '#define LIBWOLFSSL_VERSION_STRING "5.9.4"' "$prefix/include/wolfssl/version.h"
grep -q "HAVE_SECRET_CALLBACK" "$prefix/include/wolfssl/options.h"
echo "built wolfSSL 5.9.4 (static) into $prefix, $jobs jobs"
