#!/bin/sh
# Builds tools/mlkem-native/harness.c against mlkem-native's single-unit build of all three ML-KEM sets
# (examples/monolithic_build_multilevel of submodules/mlkem-native, at the commit this repository pins: the tag
# v2.1.0), with the randomized API compiled out (MLK_CONFIG_NO_RANDOMIZED_API): the harness calls only keypair_derand,
# enc_derand, dec and check_pk, so no random number generator is linked. Checklist row 4.4g.13; CI job enterprise-pki.
#
#   sh tools/mlkem-native/build.sh <output binary>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
ex="$root/submodules/mlkem-native/examples/monolithic_build_multilevel"
out=${1:?usage: build.sh <output binary>}
if [ ! -f "$ex/mlkem_native_all.c" ]; then
  echo "submodules/mlkem-native is not checked out: git submodule update --init --depth 1 submodules/mlkem-native" >&2
  exit 1
fi
"${CC:-cc}" -O2 -std=c99 -Wall -Wextra -Werror -DMLK_CONFIG_NO_RANDOMIZED_API \
  -I"$ex" -I"$ex/mlkem_native" "$ex/mlkem_native_all.c" "$here/harness.c" -o "$out"
echo "built $out from mlkem-native at $(git -C "$root/submodules/mlkem-native" rev-parse --short HEAD)"
