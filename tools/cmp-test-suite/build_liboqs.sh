#!/bin/sh
# liboqs for Siemens' CMP test suite (checklist row 4.4h.108): submodules/liboqs (0.17.0), the commit
# services/pqc-validator builds, configured as that image's build is (a shared library, the library alone, Release),
# with XMSS and its key generation and signing on, which the image leaves off. The suite's setup loads its XMSS and
# XMSS^MT test keys through liboqs-python's StatefulSignature, and liboqs refuses those calls unless it is built with
# OQS_ENABLE_SIG_STFL_XMSS and OQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN; no test the selection runs signs
# with a stateful key. LMS stays off, as in the image, and the build fails if it is on. CI only (job cmp-test-suite):
# this library is in no image.
#
# Usage: build_liboqs.sh SOURCE BUILD_DIR INSTALL_DIR (the default generator, so that nothing beyond cmake and a
# compiler is needed)
set -eu
src=$1 build=$2 prefix=$3
cmake -S "$src" -B "$build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ENABLE_SIG_STFL_XMSS=ON \
  -DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON \
  -DCMAKE_INSTALL_PREFIX="$prefix" > "$build.cmake.log"
# The job count is given: with no number, the Makefile generator runs make -j with no limit. On 2026-12-18 a GitHub
# runner was shut down mid-build with every object of liboqs compiling at once; nproc jobs keep it to the runner's CPUs.
cmake --build "$build" --parallel "$(nproc)" > "$build.build.log"
cmake --install "$build" > "$build.install.log"
config="$prefix/include/oqs/oqsconfig.h"
grep -qx '#define OQS_VERSION_TEXT "0.17.0"' "$config"
grep -qx '#define OQS_ENABLE_SIG_STFL_XMSS 1' "$config"
grep -qx '#define OQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN 1' "$config"
! grep -q '^#define OQS_ENABLE_SIG_STFL_LMS' "$config"
echo "liboqs 0.17.0 in $prefix: XMSS with key generation and signing, LMS off"
