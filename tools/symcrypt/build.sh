#!/bin/sh
# Builds SymCrypt v103.13.1 and the SymCrypt provider for OpenSSL (SymCrypt-OpenSSL 1.11.3) from submodules/SymCrypt and
# submodules/SymCrypt-OpenSSL, against an OpenSSL 3.5 install, for the CI job symcrypt (checklist rows 4.4f.30, 4.4g.41
# and 4.4g.42). Both are MIT: they are built and run in that job only, and nothing of them is copied into this
# repository, built into an image or the page's bundle.
#
#   sh tools/symcrypt/build.sh OPENSSL_PREFIX OUT
#
# SymCrypt is built with CMake as its BUILD.md describes, a Release build of its generic Linux module (libsymcrypt.so)
# with FIPS off: no jitterentropy (its submodule is not fetched), no FIPS post-processing and no unit tests; its
# assembly is translated by its own script with the runner's Python. SymCrypt-OpenSSL is built with CMake as its README
# describes, its LinuxUserMode-AMD64 toolchain file, against that module and the given OpenSSL; only its provider,
# symcryptprovider.so, is built (its engine is for OpenSSL 1.1.1). SymCrypt-OpenSSL 1.11.3 does not build against
# OpenSSL 4.x, whose ASN1_STRING is opaque, so the job's OpenSSL is 3.5.10. The tracked sources are not changed; both
# builds write generated headers that the projects' .gitignore names into their source trees (SymCrypt's inc/buildInfo.h
# and inc/symcrypt_internal_shared.inc, the provider's inc/p_scossl_base.h).
#
# OUT gets symcrypt/ (the module), symcryptprovider.so, openssl-symcrypt.cnf (a configuration that loads the SymCrypt
# provider and OpenSSL's base provider and no other: so whatever OpenSSL does with it, SymCrypt computes), openssl-symcrypt
# (OpenSSL's command line with that configuration) and symcrypt-tls-server (tools/symcrypt/symcrypt_tls_server.c, linked
# to the given OpenSSL's libssl). The configuration must list exactly those two providers, the SymCrypt provider at
# 1.11.3, and its key exchange, signature and TLS group lists must name what the checks use, or the build stops here.
set -eu
[ "$#" -eq 2 ] || { echo "usage: build.sh OPENSSL_PREFIX OUT"; exit 2; }
openssl=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
jobs=${SYMCRYPT_BUILD_JOBS:-$(nproc)}
log=$out/logs
mkdir -p "$log"
for s in SymCrypt SymCrypt-OpenSSL; do
  [ -f "$root/submodules/$s/CMakeLists.txt" ] || {
    echo "submodules/$s is not checked out: git submodule update --init --checkout --depth 1 submodules/$s"; exit 1; }
done

cmake -S "$root/submodules/SymCrypt" -B "$out/symcrypt-build" -DCMAKE_BUILD_TYPE=Release -DSYMCRYPT_FIPS_BUILD=OFF \
  -DSYMCRYPT_UNIT_TESTS=OFF -DSYMCRYPT_STRIP_BINARY=OFF -DSYMCRYPT_FIPS_POSTPROCESS=OFF \
  > "$log/symcrypt-cmake.log" 2>&1 || { tail -40 "$log/symcrypt-cmake.log"; exit 1; }
cmake --build "$out/symcrypt-build" -j "$jobs" --target symcrypt_generic_posix > "$log/symcrypt-build.log" 2>&1 \
  || { tail -50 "$log/symcrypt-build.log"; exit 1; }
mkdir -p "$out/symcrypt"
cp -P "$out/symcrypt-build/module/generic/"libsymcrypt.so* "$out/symcrypt/"
ls "$out/symcrypt/libsymcrypt.so.103.13.1" > /dev/null

cmake -S "$root/submodules/SymCrypt-OpenSSL" -B "$out/scossl-build" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$root/submodules/SymCrypt-OpenSSL/cmake-toolchain/LinuxUserMode-AMD64.cmake" \
  -DSYMCRYPT_ROOT_DIR="$root/submodules/SymCrypt" -DSYMCRYPT_LIBRARY="$out/symcrypt/libsymcrypt.so" -DOPENSSL_ROOT_DIR="$openssl" \
  > "$log/scossl-cmake.log" 2>&1 || { tail -40 "$log/scossl-cmake.log"; exit 1; }
grep -q "found suitable version \"3\.5\." "$log/scossl-cmake.log" || { echo "SymCrypt-OpenSSL did not find OpenSSL 3.5"; cat "$log/scossl-cmake.log"; exit 1; }
cmake --build "$out/scossl-build" -j "$jobs" --target scossl_provider > "$log/scossl-build.log" 2>&1 \
  || { tail -50 "$log/scossl-build.log"; exit 1; }
cp "$out/scossl-build/SymCryptProvider/symcryptprovider.so" "$out/"

cat > "$out/openssl-symcrypt.cnf" <<EOF
openssl_conf = openssl_init
[openssl_init]
providers = providers_sect
[providers_sect]
symcryptprovider = symcrypt_sect
base = base_sect
[symcrypt_sect]
module = $out/symcryptprovider.so
activate = 1
[base_sect]
activate = 1
EOF
printf '#!/bin/sh\nLD_LIBRARY_PATH="%s/lib:%s/symcrypt" OPENSSL_CONF="%s/openssl-symcrypt.cnf" exec "%s/bin/openssl" "$@"\n' \
  "$openssl" "$out" "$out" "$openssl" > "$out/openssl-symcrypt"
chmod +x "$out/openssl-symcrypt"

"$out/openssl-symcrypt" list -providers > "$log/providers.txt"
test "$(grep -cE '^  [^ ]' "$log/providers.txt")" -eq 2
grep -qx "  base" "$log/providers.txt" && grep -qx "  symcryptprovider" "$log/providers.txt"
grep -qx "    version: 1.11.3" "$log/providers.txt"
"$out/openssl-symcrypt" list -kem-algorithms > "$log/kem.txt"
"$out/openssl-symcrypt" list -signature-algorithms > "$log/signature.txt"
"$out/openssl-symcrypt" list -tls-groups -tls1_3 > "$log/groups.txt"
for want in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 ML-KEM-768; do
  grep -q "$want.* @ symcryptprovider" "$log/kem.txt" || { echo "no $want in the SymCrypt provider's KEMs"; cat "$log/kem.txt"; exit 1; }
done
for want in ML-DSA-44 ML-DSA-65 ML-DSA-87 MLDSA44-ECDSA-P256-SHA256 MLDSA65-ECDSA-P256-SHA512 MLDSA65-ECDSA-P384-SHA512 \
  MLDSA87-ECDSA-P384-SHA512; do
  grep -q "$want.* @ symcryptprovider" "$log/signature.txt" || { echo "no $want in the SymCrypt provider's signatures"; exit 1; }
done
tr ':' '\n' < "$log/groups.txt" | grep -qx X25519MLKEM768

"${CC:-cc}" -std=c11 -D_DEFAULT_SOURCE -O2 -Wall -Wextra -Werror -I"$openssl/include" "$here/symcrypt_tls_server.c" \
  -L"$openssl/lib" -Wl,-rpath,"$openssl/lib" -lssl -lcrypto -o "$out/symcrypt-tls-server"
echo "built SymCrypt $(git -C "$root/submodules/SymCrypt" rev-parse --short HEAD) and SymCrypt-OpenSSL" \
  "$(git -C "$root/submodules/SymCrypt-OpenSSL" rev-parse --short HEAD) against OpenSSL $("$out/openssl-symcrypt" version | cut -d' ' -f2) into $out"
