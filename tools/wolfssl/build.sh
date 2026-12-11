#!/bin/sh
# Builds wolfSSL 5.9.4 and wolfPKCS11 2.2.0 for the CI job wolfssl (checklist rows 4.4g.30, 4.4g.31, 4.4f.27, 4.4h.93
# and 4.4h.94). Both are GPL-3.0-or-later: they are built and run in that job only, and nothing of them is copied into
# this repository, built into an image or the page's bundle.
#
#   sh tools/wolfssl/build.sh WOLFSSL_SOURCE WOLFPKCS11_SOURCE INSTALL_PREFIX
#
# The sources are the release archives the job checks against their pinned SHA-256, unpacked; neither carries a
# generated configure script, so each is bootstrapped with its own autogen.sh (autoconf, automake and libtool, which the
# runner has). Neither source is changed.
#
# wolfSSL is built as a static library with position-independent code, its tests, benchmarks and examples left out,
# with what the job's checks call: TLS 1.3 with ML-KEM's hybrids (on by default) and ML-DSA, X25519 and the NIST
# curves, the TLS 1.3 secret callback (HAVE_SECRET_CALLBACK, through which tools/tls/wolfssl_keylog.c writes its key
# log; the configure option --enable-keylog-export would also define SHOW_SECRETS and write a file of its own), the
# keying material exporter (without it wolfSSL derives no exporter secret, so it would log none), PKCS #7 / CMS, whose
# SignedData has ML-DSA from 5.9.4 on (RFC 9882), and CRLs with certificate generation, which wc_MakeCRL_ex and
# wc_SignCRL_ex2 (5.9.4: a CRL signed with a post-quantum key) both need; and with the options and defines wolfPKCS11's
# README asks of the wolfSSL it is built on (AES-CFB, RSA-PSS, key generation, password-based keys, scrypt, public
# multiprecision functions, RSA direct, AES-ECB and AES key wrap). The configure summary must say each feature the
# checks need is on, or the build stops here rather than in a check.
#
# wolfPKCS11 is built as a shared PKCS#11 module with PKCS#11 3.2, ML-DSA and ML-KEM, that static wolfSSL linked into
# it with its symbols hidden (its --with-static-wolfssl), so the module needs no wolfSSL beside it and exports only the
# C_ functions.
set -eu
[ "$#" -eq 3 ] || { echo "usage: build.sh WOLFSSL_SOURCE WOLFPKCS11_SOURCE INSTALL_PREFIX"; exit 2; }
wolfssl=$1
wolfpkcs11=$2
prefix=$3
jobs=${WOLFSSL_BUILD_JOBS:-$(nproc)}
log=$prefix/logs
mkdir -p "$log"

cd "$wolfssl"
./autogen.sh > "$log/wolfssl-autogen.log" 2>&1 || { tail -30 "$log/wolfssl-autogen.log"; exit 1; }
./configure --prefix="$prefix" --enable-static --disable-shared --with-pic \
  --disable-examples --disable-crypttests --disable-benchmark \
  --enable-tls13 --enable-mlkem --enable-mldsa --enable-curve25519 --enable-ecc --enable-supportedcurves \
  --enable-sha3 --enable-shake128 --enable-shake256 --enable-keying-material \
  --enable-pkcs7 --enable-crl --enable-certgen \
  --enable-aescfb --enable-rsapss --enable-keygen --enable-pwdbased --enable-scrypt \
  C_EXTRA_FLAGS="-DHAVE_SECRET_CALLBACK -DWOLFSSL_PUBLIC_MP -DWC_RSA_DIRECT -DHAVE_AES_ECB -DHAVE_AES_KEYWRAP" \
  > "$log/wolfssl-configure.log" 2>&1 || { tail -40 "$log/wolfssl-configure.log"; exit 1; }
for feature in "TLS v1.3" "MLKEM" "ML-DSA" "PQ/T hybrids" "CURVE25519" "ECC" "SHAKE256" "Keying Material Exporter" \
  "PKCS#7" "CRL" "certgen" "keygen"; do
  grep -qE "^ +\* ${feature}: +yes$" "$log/wolfssl-configure.log" || { echo "wolfSSL's configure: ${feature} is not on"; \
    grep -E "^ +\* " "$log/wolfssl-configure.log"; exit 1; }
done
make -j"$jobs" > "$log/wolfssl-make.log" 2>&1 || { tail -50 "$log/wolfssl-make.log"; exit 1; }
make install > "$log/wolfssl-install.log" 2>&1 || { tail -30 "$log/wolfssl-install.log"; exit 1; }
grep -q '#define LIBWOLFSSL_VERSION_STRING "5.9.4"' "$prefix/include/wolfssl/version.h"
grep -q "HAVE_SECRET_CALLBACK" "$prefix/include/wolfssl/options.h"

cd "$wolfpkcs11"
./autogen.sh > "$log/wolfpkcs11-autogen.log" 2>&1 || { tail -30 "$log/wolfpkcs11-autogen.log"; exit 1; }
./configure --prefix="$prefix" --enable-pkcs11v32 --enable-mldsa --enable-mlkem \
  --with-static-wolfssl="$prefix/lib/libwolfssl.a" CPPFLAGS="-I$prefix/include" LDFLAGS="-L$prefix/lib" \
  > "$log/wolfpkcs11-configure.log" 2>&1 || { tail -40 "$log/wolfpkcs11-configure.log"; exit 1; }
for feature in "ML-DSA" "ML-KEM" "PKCS#11 Version 3.2"; do
  grep -qE "^ +\* ${feature}: +yes$" "$log/wolfpkcs11-configure.log" || { echo "wolfPKCS11's configure: ${feature} is not on"; \
    grep -E "^ +\* " "$log/wolfpkcs11-configure.log"; exit 1; }
done
make -j"$jobs" > "$log/wolfpkcs11-make.log" 2>&1 || { tail -50 "$log/wolfpkcs11-make.log"; exit 1; }
make install > "$log/wolfpkcs11-install.log" 2>&1 || { tail -30 "$log/wolfpkcs11-install.log"; exit 1; }
test -f "$prefix/lib/libwolfpkcs11.so"
echo "built wolfSSL 5.9.4 (static) and wolfPKCS11 2.2.0 into $prefix, $jobs jobs"
