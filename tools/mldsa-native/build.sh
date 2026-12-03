#!/bin/sh
# Builds tools/mldsa-native/harness.c against mldsa-native's single-unit build of all three ML-DSA sets
# (examples/monolithic_build_multilevel of submodules/mldsa-native, at the commit this repository pins: the tag
# v2.1.0), with the randomized API compiled out (MLD_CONFIG_NO_RANDOMIZED_API): the harness calls only
# keypair_internal, signature_internal, verify_internal and pk_from_sk, so no random number generator is linked.
# Checklist row 4.4f.17; CI job enterprise-pki.
#
#   sh tools/mldsa-native/build.sh <output binary>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
ex="$root/submodules/mldsa-native/examples/monolithic_build_multilevel"
out=${1:?usage: build.sh <output binary>}
if [ ! -f "$ex/mldsa_native_all.c" ]; then
  echo "submodules/mldsa-native is not checked out: git submodule update --init --depth 1 submodules/mldsa-native" >&2
  exit 1
fi
"${CC:-cc}" -O2 -std=c99 -Wall -Wextra -Werror -DMLD_CONFIG_NO_RANDOMIZED_API \
  -I"$ex" -I"$ex/mldsa_native" "$ex/mldsa_native_all.c" "$here/harness.c" -o "$out"
echo "built $out from mldsa-native at $(git -C "$root/submodules/mldsa-native" rev-parse --short HEAD)"
