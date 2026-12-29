#!/bin/sh
# Builds OpenSSH 10.7p2, and wolfSSL 5.9.6 with wolfSSH 1.6.0, for the CI job ssh-mldsa (checklist row 4.4m.1).
#
#   sh tools/ssh-mldsa/build.sh OPENSSH_SOURCE WOLFSSL_SOURCE WOLFSSH_SOURCE WOLFSSH_SOURCE_COPY INSTALL_PREFIX
#
# The sources are the release archives the job checks against their pinned SHA-256, unpacked; none of them is changed,
# except WOLFSSH_SOURCE_COPY, a second unpacked copy of wolfSSH's archive, in which the one name of its ML-DSA-44 and
# Ed25519 composite, "ssh-mldsa44-ed25519@openssh.com", becomes "ssh-mldsa44-ed25519" (its three places in
# src/internal.c, and nothing else) and which is installed apart, as wolfssh-renamed: an experiment, to see whether the
# name is all that keeps that composite from OpenSSH's and x/crypto's (tools/ssh-mldsa/matrix.py --wolfssh-renamed).
# OpenSSH is BSD-licensed; wolfSSL and wolfSSH are GPL-3.0-or-later, so they are built and run in that job only, and
# nothing of them is copied into this repository, built into an image or the page's bundle.
#
# OpenSSH: the portable release, with the system's libcrypto and zlib, installed without host keys (install-nokeys).
# Its ML-DSA (the composites ssh-mldsa44-ed25519 and ssh-mldsa87-p384) and ML-KEM (mlkem768x25519-sha256) are libcrux's, built in; ssh -Q
# must list both, or the build stops here.
#
# wolfSSL: a library of its own for wolfSSH, apart from the one the wolfssl job builds: wolfSSH needs it built with
# --enable-wolfssh (wolfssh/internal.h stops with #error otherwise), with ML-DSA and ML-KEM, X25519 for
# mlkem768x25519-sha256, Ed25519 and Ed448 with the streaming verify wolfSSH's composites with them need
# (WOLFSSL_ED25519_STREAMING_VERIFY and its Ed448 twin, wolfssh/internal.h), and key generation, for wolfSSH's
# keygen.h. Shared, so that wolfSSH and tools/ssh-mldsa/wolfssh_peer.c link the same one.
#
# wolfSSH: shared, with its key generation (wolfssh/keygen.h), linked to that wolfSSL.
set -eu
[ "$#" -eq 5 ] || {
  echo "usage: build.sh OPENSSH_SOURCE WOLFSSL_SOURCE WOLFSSH_SOURCE WOLFSSH_SOURCE_COPY INSTALL_PREFIX"; exit 2; }
openssh=$1
wolfssl=$2
wolfssh=$3
renamed=$4
prefix=$5
jobs=${SSH_BUILD_JOBS:-$(nproc)}
log=$prefix/logs
mkdir -p "$log"

cd "$openssh"
./configure --prefix="$prefix/openssh" --with-privsep-path="$prefix/openssh/empty" \
  > "$log/openssh-configure.log" 2>&1 || { tail -40 "$log/openssh-configure.log"; exit 1; }
make -j"$jobs" > "$log/openssh-make.log" 2>&1 || { tail -50 "$log/openssh-make.log"; exit 1; }
make install-nokeys > "$log/openssh-install.log" 2>&1 || { tail -30 "$log/openssh-install.log"; exit 1; }
"$prefix/openssh/bin/ssh" -V 2>&1 | grep -q "^OpenSSH_10.7p2"
"$prefix/openssh/bin/ssh" -Q key | grep -qx "ssh-mldsa44-ed25519" || { echo "OpenSSH has no ssh-mldsa44-ed25519"; exit 1; }
"$prefix/openssh/bin/ssh" -Q kex | grep -qx "mlkem768x25519-sha256" || { echo "OpenSSH has no mlkem768x25519-sha256"; exit 1; }

cd "$wolfssl"
./autogen.sh > "$log/wolfssl-autogen.log" 2>&1 || { tail -30 "$log/wolfssl-autogen.log"; exit 1; }
./configure --prefix="$prefix/wolfssl" --enable-shared --disable-static \
  --disable-examples --disable-crypttests --disable-benchmark \
  --enable-wolfssh --enable-mldsa --enable-mlkem --enable-curve25519 --enable-ed25519 --enable-ed25519-stream \
  --enable-ed448 --enable-ed448-stream \
  --enable-ecc --enable-sha3 --enable-shake256 --enable-keygen \
  > "$log/wolfssl-configure.log" 2>&1 || { tail -40 "$log/wolfssl-configure.log"; exit 1; }
for feature in "ML-DSA" "MLKEM" "CURVE25519" "ED25519" "ED25519 streaming" "ED448" "ED448 streaming" "wolfSSH" "keygen"; do
  grep -qE "^ +\* ${feature}: +yes$" "$log/wolfssl-configure.log" || { echo "wolfSSL's configure: ${feature} is not on"; \
    grep -E "^ +\* " "$log/wolfssl-configure.log"; exit 1; }
done
make -j"$jobs" > "$log/wolfssl-make.log" 2>&1 || { tail -50 "$log/wolfssl-make.log"; exit 1; }
make install > "$log/wolfssl-install.log" 2>&1 || { tail -30 "$log/wolfssl-install.log"; exit 1; }
grep -q '#define LIBWOLFSSL_VERSION_STRING "5.9.6"' "$prefix/wolfssl/include/wolfssl/version.h"
grep -q "WOLFSSL_WOLFSSH" "$prefix/wolfssl/include/wolfssl/options.h"

old='"ssh-mldsa44-ed25519@openssh.com'
test "$(grep -c "$old" "$renamed/src/internal.c")" -eq 3 || {
  echo "wolfSSH's src/internal.c does not name the composite three times"; exit 1; }
test "$(grep -rl "$old" "$renamed/src" "$renamed/wolfssh")" = "$renamed/src/internal.c"
sed -i 's/"ssh-mldsa44-ed25519@openssh\.com/"ssh-mldsa44-ed25519/' "$renamed/src/internal.c"
test "$(grep -c "$old" "$renamed/src/internal.c")" -eq 0

for tree in wolfssh:"$wolfssh" wolfssh-renamed:"$renamed"; do
  name=${tree%%:*}
  cd "${tree#*:}"
  ./autogen.sh > "$log/$name-autogen.log" 2>&1 || { tail -30 "$log/$name-autogen.log"; exit 1; }
  ./configure --prefix="$prefix/$name" --with-wolfssl="$prefix/wolfssl" --enable-keygen \
    LDFLAGS="-Wl,-rpath,$prefix/wolfssl/lib" \
    > "$log/$name-configure.log" 2>&1 || { tail -40 "$log/$name-configure.log"; exit 1; }
  make -j"$jobs" > "$log/$name-make.log" 2>&1 || { tail -50 "$log/$name-make.log"; exit 1; }
  make install > "$log/$name-install.log" 2>&1 || { tail -30 "$log/$name-install.log"; exit 1; }
  grep -q '#define LIBWOLFSSH_VERSION_STRING "1.6.0"' "$prefix/$name/include/wolfssh/version.h"
  test -f "$prefix/$name/lib/libwolfssh.so"
done
echo "built OpenSSH 10.7p2, wolfSSL 5.9.6, wolfSSH 1.6.0 and the renamed copy into $prefix, $jobs jobs"
