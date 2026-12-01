#!/bin/sh
# OpenSSL 3.5 reads the ML-KEM certificates /ca issues by CMP (RFC 9810, the indirect method),
# and their keys in each form of RFC 9935 section 6. Run in the TLS demo's image (CI job
# tls-demo, checklist row 4.4h.14) over what src/lib/pki/opensslInterop.test.ts wrote under
# ca-mlkem/ with PKI_EXPORT_DIR, mounted at /pki:
#   - each certificate's path to its ML-DSA root verifies, at the time the hierarchy was made
#     (at.txt), since the page makes it at a fixed time;
#   - OpenSSL reads the key as the set's, and the key usage as keyEncipherment alone;
#   - the seed, expanded and both forms are each read as the certificate's key, and the "both"
#     key whose expanded half belongs to another seed is refused by OpenSSL's seed check;
#   - OpenSSL encapsulates to the certificate's key and decapsulates with the seed form, and
#     leaves the ciphertext and shared secret (openssl-ct.bin, openssl-ss.bin) for the page to
#     open with its own key (OPENSSL_KEM_DIR).
set -u
n=0
for s in ML-KEM-512 ML-KEM-768 ML-KEM-1024; do
  d=/pki/ca-mlkem/$s
  at=$(cat "$d/at.txt")
  openssl verify -attime "$at" -CAfile "$d/0-root.pem" -untrusted "$d/1-intermediate.pem" -untrusted "$d/2-issuing.pem" \
    "$d/certificate.pem" 2>&1 | grep -q ": OK$" || { echo "$s: the path does not verify"; exit 1; }
  openssl x509 -in "$d/certificate.pem" -noout -text > /tmp/text
  grep -q "Public Key Algorithm: $s$" /tmp/text || { echo "$s: OpenSSL does not read an $s key"; exit 1; }
  [ "$(grep -A1 "X509v3 Key Usage: critical" /tmp/text | tail -1 | tr -d " ")" = "KeyEncipherment" ] \
    || { echo "$s: the key usage is not keyEncipherment alone"; exit 1; }
  openssl x509 -in "$d/certificate.pem" -pubkey -noout > /tmp/cert.pub
  for f in seed expanded both; do
    openssl pkey -inform DER -in "$d/key-$f.der" -pubout -out "/tmp/$f.pub" 2>/dev/null || { echo "$s: OpenSSL refuses the $f form"; exit 1; }
    cmp -s "/tmp/$f.pub" /tmp/cert.pub || { echo "$s: the $f form is not the certificate's key"; exit 1; }
  done
  if openssl pkey -inform DER -in "$d/key-inconsistent.der" -noout 2>/tmp/err; then echo "$s: OpenSSL read the inconsistent key"; exit 1; fi
  grep -q "check_seed:invalid key" /tmp/err || { echo "$s: the inconsistent key was refused for another reason: $(head -c 200 /tmp/err)"; exit 1; }
  openssl pkeyutl -encap -inkey /tmp/cert.pub -pubin -out "$d/openssl-ct.bin" -secret "$d/openssl-ss.bin" || exit 1
  openssl pkeyutl -decap -keyform DER -inkey "$d/key-seed.der" -in "$d/openssl-ct.bin" -secret /tmp/ss.bin || exit 1
  cmp -s "$d/openssl-ss.bin" /tmp/ss.bin || { echo "$s: OpenSSL does not decapsulate its own ciphertext with the seed form"; exit 1; }
  # Written by root in the container; the page's test reads them as the runner's user.
  chmod 0644 "$d/openssl-ct.bin" "$d/openssl-ss.bin"
  n=$((n+1))
done
[ "$n" -eq 3 ] || exit 1
echo "OpenSSL reads /ca's three ML-KEM certificates: each path verifies, each key is keyEncipherment alone, the seed, expanded and both forms are the certificate's key, the inconsistent one is refused, and it encapsulates to each"
