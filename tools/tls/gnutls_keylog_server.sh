#!/bin/sh
# A TLS 1.3 server made with GnuTLS's gnutls-serv, for the page's TLS code to reach (checklist row 4.4g.16).
#
#   sh tools/tls/gnutls_keylog_server.sh PORT KEYLOG CERTFILE KEYFILE
#
# It runs in the CI job enterprise-pki, in an image made from Fedora 44 (pinned by digest) with Fedora's
# gnutls-utils 3.8.14-1.fc44, whose libgnutls carries leancrypto 1.6.0: GnuTLS's ML-KEM and ML-DSA are leancrypto's,
# not OpenSSL's. Before it serves, it checks what the summary line says: the version gnutls-cli reports, the
# leancrypto the gnutls package declares it bundles, and that the priority string below selects TLS 1.3,
# AES-128-GCM, RFC 10024's three hybrids and ML-DSA-65 and nothing else (gnutls-cli --list prints the names a
# priority string selects, and a name GnuTLS does not know is a syntax error).
#
# gnutls-serv then serves TLS 1.3 in its echo mode, which sends back what it reads with nothing added (a CRLF would come
# back as LF; the test's line ends in LF alone), with the ML-DSA-65 certificate and key it is given (a self-signed test
# certificate the CI job makes with OpenSSL for the run), and asks for no client certificate. Its key log goes where the SSLKEYLOGFILE variable points, which libgnutls reads: the NSS
# key log format, the client random and the secret in lower-case hex, the exporter secret beside the four traffic
# secrets. gnutls-serv has no option for the address it listens on and takes every address of the container; the CI
# step publishes the port on the runner's loopback address only. src/lib/tls/opensslKeylog.test.ts and
# src/lib/tls/serverFlight.test.ts, run with TLS_PEER=GnuTLS, are its clients. This prints
# "GnuTLS <version> (leancrypto <version>), listening" once the server's socket listens, and serves until stopped.
set -eu
[ "$#" -eq 4 ] || { echo "usage: gnutls_keylog_server.sh PORT KEYLOG CERTFILE KEYFILE"; exit 2; }
port=$1
keylog=$2
cert=$3
key=$4
priority=NONE:+VERS-TLS1.3:+AES-128-GCM:+AEAD:+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP384R1-MLKEM1024:+SIGN-ML-DSA-65:+CTYPE-X509

version=$(gnutls-cli --version | sed -n '1s/^gnutls-cli //p')
leancrypto=$(rpm -q --provides gnutls | sed -n 's/^bundled(leancrypto) = //p')
[ -n "$version" ] || { echo "gnutls-cli did not report its version"; exit 1; }
[ -n "$leancrypto" ] || { echo "the gnutls package does not declare a bundled leancrypto"; exit 1; }
listing=$(gnutls-cli --priority "$priority" --list 2>&1) || true
for line in \
  "Protocols: VERS-TLS1.3" \
  "Ciphers: AES-128-GCM" \
  "Groups: GROUP-X25519-MLKEM768, GROUP-SECP256R1-MLKEM768, GROUP-SECP384R1-MLKEM1024" \
  "PK-signatures: SIGN-ML-DSA-65"; do
  if ! printf '%s\n' "$listing" | grep -qxF "$line"; then
    printf '%s\n' "$listing" | head -20
    echo "not selected: $line"
    exit 1
  fi
done

SSLKEYLOGFILE=$keylog gnutls-serv --echo --disable-client-cert --port "$port" --priority "$priority" \
  --x509certfile "$cert" --x509keyfile "$key" &
server=$!
trap 'kill "$server" 2> /dev/null; exit 0' TERM INT

# Listening: in this container's /proc/net/tcp, a socket on the IPv4 wildcard address and the port, in state 0A
# (LISTEN).
hexport=$(printf '%04X' "$port")
i=0
until grep -q "^ *[0-9]*: 00000000:$hexport 00000000:0000 0A " /proc/net/tcp; do
  kill -0 "$server" 2> /dev/null || { echo "gnutls-serv stopped before it listened"; exit 1; }
  i=$((i + 1))
  [ "$i" -le 100 ] || { echo "gnutls-serv did not listen within 20 s"; exit 1; }
  sleep 0.2
done
echo "GnuTLS $version (leancrypto $leancrypto), listening"
wait "$server"
