#!/bin/sh
# Builds s2n-tls's s2nc, s2nd and policy, linked statically to AWS-LC's libcrypto, for the CI job tls-demo
# (checklist rows 4.4g.24 to 4.4g.26). Nothing of it is shipped.
#
#   sh tools/s2n-tls/build.sh AWS_LC_SOURCE S2N_TLS_SOURCE BUILD_DIR INSTALL_PREFIX
#
# AWS-LC (v5.15.0, fetched by its commit id) is built as libcrypto alone: no libssl, no tool, no tests, no Go or Perl (its
# release tags carry the generated assembly), and ENABLE_SOURCE_MODIFICATION off, so nothing is written into the
# submodule. s2n-tls (submodules/s2n-tls, v1.7.15) is configured with BUILD_TESTING on, which is what defines its
# s2nc, s2nd and policy targets; only those three are built, not its unit tests. Its configure output must say that
# the libcrypto supports ML-DSA and ML-KEM, or the build stops. The three binaries are copied to INSTALL_PREFIX/bin.
set -eu
[ "$#" -eq 4 ] || { echo "usage: build.sh AWS_LC_SOURCE S2N_TLS_SOURCE BUILD_DIR INSTALL_PREFIX"; exit 2; }
aws_lc=$1
s2n=$2
build=$3
prefix=$4
if [ -z "${CMAKE_GENERATOR:-}" ]; then
  if command -v ninja > /dev/null; then CMAKE_GENERATOR=Ninja; else CMAKE_GENERATOR="Unix Makefiles"; fi
fi
export CMAKE_GENERATOR
jobs=$(nproc)
mkdir -p "$build"
cmake -S "$aws_lc" -B "$build/aws-lc" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$build/aws-lc-install" \
  -DBUILD_TESTING=OFF -DBUILD_LIBSSL=OFF -DBUILD_TOOL=OFF -DDISABLE_GO=ON -DDISABLE_PERL=ON \
  -DENABLE_SOURCE_MODIFICATION=OFF > "$build/aws-lc-configure.log" 2>&1 || { tail -30 "$build/aws-lc-configure.log"; exit 1; }
cmake --build "$build/aws-lc" --target install -j "$jobs" > "$build/aws-lc-build.log" 2>&1 || { tail -30 "$build/aws-lc-build.log"; exit 1; }
cmake -S "$s2n" -B "$build/s2n-tls" -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$build/aws-lc-install" \
  -DBUILD_TESTING=ON -DBUILD_SHARED_LIBS=OFF > "$build/s2n-configure.log" 2>&1 || { tail -30 "$build/s2n-configure.log"; exit 1; }
grep -q "feature S2N_LIBCRYPTO_SUPPORTS_MLDSA: TRUE" "$build/s2n-configure.log"
grep -q "feature S2N_LIBCRYPTO_SUPPORTS_MLKEM: TRUE" "$build/s2n-configure.log"
cmake --build "$build/s2n-tls" --target s2nc s2nd policy -j "$jobs" > "$build/s2n-build.log" 2>&1 || { tail -30 "$build/s2n-build.log"; exit 1; }
mkdir -p "$prefix/bin"
cp "$build/s2n-tls/bin/s2nc" "$build/s2n-tls/bin/s2nd" "$build/s2n-tls/bin/policy" "$prefix/bin/"
echo "built s2nc, s2nd and policy with $CMAKE_GENERATOR, $jobs jobs"
