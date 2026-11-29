#!/bin/sh
# One TLS 1.3 handshake against this image's own server over X25519MLKEM768
# (RFC 10024), the server authenticated with the ML-DSA chain the image made
# (an ML-DSA-65 root over an ML-DSA-44 server certificate, RFC 9881). The client
# must negotiate the group, see an ML-DSA CertificateVerify and verify the chain
# against the root. Exit 0 only if every line it looks for is there.
#
#   docker run --rm pqcqkd/pqc-tls-demo-native:local check-handshake
#
# DEMO_DIR and PORT change where the chain is and which local port is used, so
# the same lines can be run against a host OpenSSL 3.5.
set -eu
D="${DEMO_DIR:-/etc/ssl/demo}"
PORT="${PORT:-4433}"
openssl s_server -tls1_3 -groups X25519MLKEM768 -accept "127.0.0.1:$PORT" \
  -cert "$D/server.pem" -key "$D/server.key" -www >/tmp/check-handshake-server.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
i=0
until openssl s_client -tls1_3 -groups X25519MLKEM768 -connect "127.0.0.1:$PORT" </dev/null >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -ge 50 ]; then echo "the server did not answer"; cat /tmp/check-handshake-server.log; exit 1; fi
  sleep 0.2
done
out=$(openssl s_client -tls1_3 -groups X25519MLKEM768 -CAfile "$D/root.pem" -verify_return_error \
  -servername tls35.pqcqkd.local -connect "127.0.0.1:$PORT" </dev/null 2>&1)
fail=0
for want in "Negotiated TLS1.3 group: X25519MLKEM768" "Peer signature type: mldsa44" "Verification: OK" \
            "Verify return code: 0 (ok)"; do
  if printf '%s\n' "$out" | grep -qF "$want"; then echo "ok    $want"; else echo "FAIL  $want"; fail=1; fi
done
if [ "$fail" -ne 0 ]; then printf '%s\n' "$out" | tail -40; exit 1; fi
