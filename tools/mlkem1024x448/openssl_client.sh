#!/bin/sh
# OpenSSL's s_client as the TLS 1.3 client of src/lib/tls/clientFlight.test.ts (the CI job mlkem1024x448, checklist row
# 4.4g.45), for OpenSSL's master, the one OpenSSL with MLKEM1024X448 so far:
#
#   OPENSSL=<the openssl binary> sh tools/mlkem1024x448/openssl_client.sh PORT KEYLOG ROOT_PEM GROUP
#
# s_client connects to port PORT of the IPv4 loopback address over TLS 1.3 alone, offering GROUP alone (it sends a key
# share for the first group it offers), trusts ROOT_PEM alone and stops at a certificate it cannot verify
# (-verify_return_error), and writes its key log to KEYLOG. It sends one line once the handshake is done and, with
# -quiet, keeps reading after its input has ended, until the server sends close_notify, as the page's server does after
# its answer. This prints "read: " and the line the server sent back and exits 0; if no line came back (the handshake
# failed, and s_client sent its alert), it prints the end of what s_client said and exits 1. That exit status is this
# script's reading of s_client's output; the alert itself the test reads off the connection.
set -u
[ "$#" -eq 4 ] || { echo "usage: openssl_client.sh PORT KEYLOG ROOT_PEM GROUP"; exit 2; }
out=$(printf "a line from OpenSSL's client\n" | timeout 20 "${OPENSSL:-openssl}" s_client -connect "127.0.0.1:$1" -tls1_3 \
  -groups "$4" -CAfile "$3" -verify_return_error -keylogfile "$2" -quiet 2>&1)
line=$(printf '%s\n' "$out" | grep -m1 "^the page heard: " || true)
if [ -n "$line" ]; then
  echo "read: $line"
  exit 0
fi
printf '%s\n' "$out" | tail -5
exit 1
