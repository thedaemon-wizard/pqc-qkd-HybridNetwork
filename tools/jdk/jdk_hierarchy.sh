#!/bin/sh
# keytool, the JDK's own, makes an ML-DSA hierarchy of /ca's shape for /ca's checks to read (checklist row 4.4h.97),
# run in the pinned Temurin image:
#
#   sh tools/jdk/jdk_hierarchy.sh OUT
#
# A root (ML-DSA-87), an intermediate CA (ML-DSA-65, pathLen 1), an issuing CA (ML-DSA-65, pathLen 0) and an end entity
# (ML-DSA-44), each tier below the root issued by keytool -gencert from the PKCS #10 request keytool -certreq made for
# its key, with the extensions /ca gives its own: basicConstraints and keyUsage critical, keyCertSign and cRLSign for the
# CAs, digitalSignature for the end entity (keytool adds the key identifiers). All four start at the same second and
# each ends before its issuer. Then keytool -gencrl, a command its help does not list, has the issuing CA sign a CRL
# that lists the end entity (reason keyCompromise); it takes no empty list, so there is one CRL.
#
# OUT gets the certificates 0-root.pem, 1-intermediate.pem, 2-issuing.pem and 3-end-entity.pem, the requests
# <tier>-request.pem as keytool writes them, and crl-revoked.pem. The keys stay in a keystore in a directory of its
# own, removed at the end, its password made for the run.
set -eu
[ "$#" -eq 1 ] || { echo "usage: jdk_hierarchy.sh OUT"; exit 2; }
out=$1
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
JDK_KEYSTORE_PASS=$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')
export JDK_KEYSTORE_PASS
start=$(date -u '+%Y/%m/%d %H:%M:%S')
kt() { keytool "$@" -keystore "$work/ks.p12" -storetype PKCS12 -storepass:env JDK_KEYSTORE_PASS; }
o="O=PQC-QKD Hybrid PoC lab"

kt -genkeypair -alias 0-root -keyalg ML-DSA-87 -dname "CN=JDK keytool root CA (test), $o" -startdate "$start" \
  -validity 365 -ext bc:c=ca:true -ext ku:c=keyCertSign,cRLSign > /dev/null 2>&1
kt -exportcert -rfc -alias 0-root -file "$out/0-root.pem" > /dev/null 2>&1

issue() { # issue TIER ALG ISSUER DAYS CN EXTENSIONS...
  tier=$1 alg=$2 issuer=$3 days=$4 cn=$5
  shift 5
  kt -genkeypair -alias "$tier" -keyalg "$alg" -dname "CN=$cn, $o" > /dev/null 2>&1
  kt -certreq -alias "$tier" -file "$out/$tier-request.pem" > /dev/null 2>&1
  kt -gencert -alias "$issuer" -infile "$out/$tier-request.pem" -outfile "$out/$tier.pem" -rfc -startdate "$start" \
    -validity "$days" "$@" > /dev/null 2>&1
}
issue 1-intermediate ML-DSA-65 0-root 270 "JDK keytool intermediate CA (test)" -ext bc:c=ca:true,pathlen:1 -ext ku:c=keyCertSign,cRLSign
issue 2-issuing ML-DSA-65 1-intermediate 180 "JDK keytool issuing CA (test)" -ext bc:c=ca:true,pathlen:0 -ext ku:c=keyCertSign,cRLSign
issue 3-end-entity ML-DSA-44 2-issuing 30 "JDK keytool end entity (test)" -ext bc:c=ca:false -ext ku:c=digitalSignature

# keytool's -id is a decimal serial; its -printcert gives it in hex, so it is turned to decimal here, digit by digit.
hex=$(keytool -printcert -file "$out/3-end-entity.pem" 2> /dev/null | sed -n 's/^Serial number: //p' | head -1)
serial=$(echo "$hex" | awk '{
  h = tolower($0); n = 1; d[1] = 0
  for (i = 1; i <= length(h); i++) {
    carry = index("0123456789abcdef", substr(h, i, 1)) - 1
    for (j = 1; j <= n; j++) { v = d[j] * 16 + carry; d[j] = v % 10; carry = int(v / 10) }
    while (carry > 0) { n++; d[n] = carry % 10; carry = int(carry / 10) }
  }
  s = ""; for (j = n; j >= 1; j--) s = s d[j]; print s
}')
kt -gencrl -alias 2-issuing -id "$serial:1" -rfc -file "$out/crl-revoked.pem" > /dev/null 2>&1
for f in 0-root 1-intermediate 2-issuing 3-end-entity; do test -s "$out/$f.pem"; done
test -s "$out/crl-revoked.pem"
echo "keytool made a root (ML-DSA-87), an intermediate and an issuing CA (ML-DSA-65) and an end entity (ML-DSA-44), \
three requests and a CRL of the issuing CA listing the end entity"
