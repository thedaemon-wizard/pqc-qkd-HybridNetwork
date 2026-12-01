#!/bin/sh
# cfssl 1.7.2 makes an ML-DSA hierarchy of /ca's shape and its issuing CA's CRL, for the page's checks to read
# (CI job enterprise-pki, checklist row 4.4h.16). Usage: cfssl_hierarchy.sh <directory with cfssl and cfssljson> <out>
#   0-root.pem (ML-DSA-87, self-signed), 1-intermediate.pem (ML-DSA-65, pathLen 1), 2-issuing.pem (ML-DSA-65,
#   pathLen 0), 3-end-entity.pem (ML-DSA-44), each from the CSR and profile in tools/enterprise-pki/cfssl/;
#   crl-empty.pem, the issuing CA's CRL with no entry, and crl-revoked.pem, the same CRL listing the end entity
#   (PEM, as the fixtures keep them: a DER file in the tree would read as text to the repository's own checks).
# cfssl makes its CRLs with Go's deprecated Certificate.CreateCRL, which Go documents as not producing an RFC 5280
# conformant v2 CRL: the page's checks say where they differ. The private keys stay in <out>; nothing is published.
set -eu
here=$(cd "$(dirname "$0")/cfssl" && pwd); bin=$(cd "$1" && pwd); out=$2
mkdir -p "$out"; cd "$out"
"$bin/cfssl" gencert -initca "$here/root-csr.json" 2>/dev/null | "$bin/cfssljson" -bare 0-root
for t in 1-intermediate:intermediate:0-root 2-issuing:issuing:1-intermediate; do
  name=${t%%:*}; rest=${t#*:}; profile=${rest%%:*}; issuer=${rest#*:}
  "$bin/cfssl" genkey "$here/$profile-csr.json" 2>/dev/null | "$bin/cfssljson" -bare "$name"
  "$bin/cfssl" sign -ca "$issuer.pem" -ca-key "$issuer-key.pem" -config "$here/config.json" -profile "$profile" "$name.csr" 2>/dev/null \
    | "$bin/cfssljson" -bare "$name"
done
"$bin/cfssl" gencert -ca 2-issuing.pem -ca-key 2-issuing-key.pem -config "$here/config.json" -profile end-entity \
  "$here/end-entity-csr.json" 2>/dev/null | "$bin/cfssljson" -bare 3-end-entity
# The two CRLs, valid for seven days from now: one with no entry, one listing the end entity's serial (decimal).
: > serials-none.txt
"$bin/cfssl" certinfo -cert 3-end-entity.pem | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["serial_number"])' > serials-ee.txt
# cfssl gencrl prints the CRL's DER as one line of base64; it is wrapped as PEM.
gencrl() { "$bin/cfssl" gencrl "$1" 2-issuing.pem 2-issuing-key.pem 604800; }
as_pem() { echo "-----BEGIN X509 CRL-----"; tr -d '\n' | fold -w 64; echo; echo "-----END X509 CRL-----"; }
gencrl serials-none.txt | as_pem > crl-empty.pem
gencrl serials-ee.txt | as_pem > crl-revoked.pem
rm -f ./*.csr serials-*.txt
ls 0-root.pem 1-intermediate.pem 2-issuing.pem 3-end-entity.pem crl-empty.pem crl-revoked.pem > /dev/null
echo "cfssl made an ML-DSA hierarchy of /ca's shape and two CRLs of its issuing CA in $out"
