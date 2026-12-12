#!/bin/sh
# The JDK's TLS 1.3 server for the page's TLS code (checklist row 4.4g.32), run in the pinned Temurin image:
#
#   sh tools/jdk/tls_server.sh PORT WORK
#
# keytool makes an ECDSA P-256 key and a self-signed certificate for localhost in a PKCS #12 keystore under WORK
# (SunJSSE signs with no ML-DSA), writes the certificate to WORK/cert.pem for the client to compare, and makes a second
# one, WORK/other-cert.pem, that the server is not given. The keystore's password is made here for the run and never
# written to a file. Then tools/jdk/TlsEchoServer.java serves on 127.0.0.1:PORT.
set -eu
[ "$#" -eq 2 ] || { echo "usage: tls_server.sh PORT WORK"; exit 2; }
port=$1
work=$2
here=$(dirname "$0")
JDK_KEYSTORE_PASS=$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')
export JDK_KEYSTORE_PASS
for name in server other; do
  keytool -genkeypair -keystore "$work/$name.p12" -storetype PKCS12 -storepass:env JDK_KEYSTORE_PASS -alias tls \
    -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA -dname "CN=jdk-tls-test" -ext san=dns:localhost \
    -validity 1 > /dev/null 2>&1
done
keytool -exportcert -rfc -keystore "$work/server.p12" -storepass:env JDK_KEYSTORE_PASS -alias tls -file "$work/cert.pem" > /dev/null 2>&1
keytool -exportcert -rfc -keystore "$work/other.p12" -storepass:env JDK_KEYSTORE_PASS -alias tls -file "$work/other-cert.pem" > /dev/null 2>&1
exec java "$here/TlsEchoServer.java" "$port" "$work/server.p12"
