#!/bin/sh
# Builds ssh-keygen alone from OpenSSH's development branch, for the CI job ssh-mldsa (checklist row 4.4j.13).
#
#   sh tools/ssh-mldsa/build_keygen.sh WORK_DIR INSTALL_DIR
#
# The commit is of openssh/openssh-portable's master, 2026-12-23 (UTC), the day its
# 0e79d81f133573541b76c7000c3d8468e8d0466e gave ssh-mldsa44-ed25519 and ssh-mldsa87-p384 the SSHFP numbers 7 and 8 IANA
# had registered; no release has them (10.6p2, which build.sh builds, does not). Git fetches that one commit and checks
# its hash; nothing in it is changed. OpenSSH is BSD-licensed; it is built and run in that job only, with the system's
# libcrypto and zlib, and nothing of it is copied into this repository, an image or the page's bundle.
set -eu
[ "$#" -eq 2 ] || { echo "usage: build_keygen.sh WORK_DIR INSTALL_DIR"; exit 2; }
commit=fd66e88554168bc97b99762cce2ab0eaf2392cc2
work=$1
out=$2
mkdir -p "$work" "$out"
cd "$work"
git init -q .
git fetch -q --depth 1 https://github.com/openssh/openssh-portable "$commit"
git checkout -q FETCH_HEAD
test "$(git rev-parse HEAD)" = "$commit"
grep -q "SSHFP_KEY_MLDSA44_ED25519 = 7," dns.h
grep -q "SSHFP_KEY_MLDSA87_P384 = 8" dns.h
autoreconf > autoreconf.log 2>&1 || { tail -30 autoreconf.log; exit 1; }
./configure > configure.log 2>&1 || { tail -40 configure.log; exit 1; }
make -j"${SSH_BUILD_JOBS:-$(nproc)}" ssh-keygen > make.log 2>&1 || { tail -50 make.log; exit 1; }
cp ssh-keygen "$out/ssh-keygen"
echo "built ssh-keygen of openssh-portable $commit into $out"
