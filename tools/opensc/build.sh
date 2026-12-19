#!/bin/sh
# Builds OpenSC 0.27.1 (OpenSC/OpenSC, LGPL-2.1-or-later) from its release source for the CI job opensc
# (VERIFICATION_CHECKLIST row 4.4h.111), unchanged, against an OpenSSL 3.5 install, and installs it under PREFIX:
#
#   sh tools/opensc/build.sh SOURCE_DIR OPENSSL_PREFIX PREFIX
#
# Only pkcs11-tool is used, against PKCS#11 modules named on its command line, so no card reader is built: of the
# reader drivers, one of which OpenSC's configure requires, CT-API is the one that needs no library at build time.
# Strict mode (-Werror) is off so that a newer compiler's warnings do not stop the build; the source is not changed.
# OpenSC 0.27.1 does not build against OpenSSL 4.x (its src/pkcs15init/pkcs15-oberthur-awp.c reaches into ASN1_STRING,
# which OpenSSL 4 makes opaque; OpenSC/OpenSC#3655, after 0.27.1, changes it), hence OpenSSL 3.5. CI-only: nothing of
# OpenSC is copied into this repository, an image or the bundle.
set -eu
[ "$#" -eq 3 ] || { echo "usage: build.sh SOURCE_DIR OPENSSL_PREFIX PREFIX"; exit 2; }
src=$1 openssl=$2 prefix=$3
cd "$src"
PKG_CONFIG_PATH="$openssl/lib/pkgconfig" ./configure --prefix="$prefix" \
  --disable-pcsc --enable-ctapi --enable-openssl --disable-strict \
  --disable-doc --disable-man --disable-notify --disable-zlib --disable-readline --disable-cmocka \
  --enable-p11_system_config_modules="$prefix/p11-kit" --with-completiondir="$prefix/completion" > "$prefix.configure.log" 2>&1 \
  || { tail -40 "$prefix.configure.log"; exit 1; }
grep -E "^OpenSSL support: +yes$" "$prefix.configure.log"
make -j"$(nproc)" > "$prefix.make.log" 2>&1 || { tail -40 "$prefix.make.log"; exit 1; }
make install > "$prefix.install.log" 2>&1 || { tail -20 "$prefix.install.log"; exit 1; }
LD_LIBRARY_PATH="$openssl/lib:$prefix/lib" "$prefix/bin/opensc-tool" --info | head -2
