#!/bin/sh
# EJBCA Community Edition 9.6.3 (Keyfactor/ejbca-ce, LGPL-2.1) makes hierarchies of /ca's shape: a root, an intermediate
# CA, an issuing CA and an end entity, and the issuing CA's two CRLs, one with no entry and one listing the end entity
# (checklist row 4.4h.95). CI only: the official image runs pinned by digest, with no network, and nothing of it is
# shipped. Its command-line interface (bin/ejbca.sh) makes the CAs from soft crypto tokens; a composite key needs an
# alias ending in -COMPOSITE. The end entity's ML-DSA-44 key and request come from the OpenSSL given as $2, so EJBCA
# never sees a private key it did not make. Certificates and CRLs are written as PEM; no key leaves the container.
#
# usage: ejbca_hierarchy.sh <out-dir> <openssl> <name>:<root>,<intermediate>,<issuing> ...
#   e.g. mldsa:ML-DSA-87,ML-DSA-65,ML-DSA-65 comp1:MLDSA87-ECDSA-P384-SHA512,MLDSA65-ECDSA-P384-SHA512,MLDSA65-ECDSA-P384-SHA512
set -eu
OUT=$1
OPENSSL=$2
shift 2
IMAGE=keyfactor/ejbca-ce@sha256:ef574ed81c1e2bb335902f1097b09f9408fe32f2c3abbccfe80999d1c9b50164
NAME=ejbca-ci-$$
PIN=ci-token-pin
mkdir -p "$OUT"
work=$(mktemp -d)
cleanup() { docker rm -f "$NAME" > /dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

docker run -d --name "$NAME" --network none "$IMAGE" > /dev/null
i=0
until docker logs "$NAME" 2>&1 | grep -q WFLYSRV0025; do
  i=$((i + 1)); [ "$i" -le 60 ] || { docker logs "$NAME" | tail -40; echo "EJBCA did not start" >&2; exit 1; }
  sleep 3
done
E() { docker exec "$NAME" /opt/keyfactor/bin/ejbca.sh "$@"; }
# The same without its output, unless it fails: EJBCA writes its reasons to standard output, and `set -e` ended the script without one on 2026-12-30.
quiet() { E "$@" > "$work/last.log" 2>&1 || { cat "$work/last.log" >&2; echo "EJBCA refused: $1 $2" >&2; exit 1; }; }
# The CLI answers before the CA module has finished its first start: wait until it lists the CAs.
i=0
until E ca listcas > /dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -le 40 ] || { echo "EJBCA's CLI did not answer" >&2; exit 1; }
  sleep 3
done

caid() { E ca info --caname "$1" 2>/dev/null | sed -n 's/.*CA ID: *\(-\{0,1\}[0-9][0-9]*\).*/\1/p' | head -n 1; }

# make_ca <ca-name> <dn> <algorithm> <profile> [<signed-by ca-name>]
make_ca() {
  ca=$1; dn=$2; alg=$3; profile=$4; parent=${5:-}
  signedby=""
  if [ -n "$parent" ]; then signedby="--signedby $(caid "$parent")"; fi
  case $alg in
    MLDSA*-*)
      quiet cryptotoken create --token "$ca" --pin "$PIN" --autoactivate true --type SoftCryptoToken
      quiet cryptotoken generatekey --token "$ca" --alias sign-COMPOSITE --keyspec "$alg"
      quiet cryptotoken generatekey --token "$ca" --alias test-COMPOSITE --keyspec "$alg"
      printf 'certSignKey sign-COMPOSITE\ncrlSignKey sign-COMPOSITE\ndefaultKey sign-COMPOSITE\ntestKey test-COMPOSITE\n' \
        | docker exec -i "$NAME" sh -c "cat > /tmp/$ca.properties"
      # shellcheck disable=SC2086
      E ca init --caname "$ca" --dn "$dn" --tokenName "$ca" --tokenPass "$PIN" -v 3650 --policy null -s "$alg" \
        --tokenprop "/tmp/$ca.properties" -certprofile "$profile" $signedby > "$work/$ca.log" 2>&1 || true ;;  # the line below reads the log
    *)
      # shellcheck disable=SC2086
      E ca init --caname "$ca" --dn "$dn" --tokenName "$ca" --tokenType soft --tokenPass "$PIN" -v 3650 --policy null \
        -s "$alg" --keyspec "$alg" --keytype "$alg" -certprofile "$profile" $signedby > "$work/$ca.log" 2>&1 || true ;;  # the line below reads the log
  esac
  grep -q "CA initialized" "$work/$ca.log" || { cat "$work/$ca.log"; echo "EJBCA did not make $ca" >&2; exit 1; }
}

# first_pem <file> <label>: the first PEM block of the label, as EJBCA's files may carry text before it
first_pem() { awk -v l="$2" '$0 == "-----BEGIN " l "-----" {p = 1} p {print} $0 == "-----END " l "-----" {exit}' "$1"; }

made=0
crls=0
for spec in "$@"; do
  name=${spec%%:*}
  set -- $(echo "${spec#*:}" | tr ',' ' ')
  root=$name-root; inter=$name-intermediate; issuing=$name-issuing; ee=$name-ee
  make_ca "$root" "CN=EJBCA $name root,O=PQC-QKD Hybrid lab" "$1" ROOTCA
  make_ca "$inter" "CN=EJBCA $name intermediate,O=PQC-QKD Hybrid lab" "$2" SUBCA "$root"
  make_ca "$issuing" "CN=EJBCA $name issuing,O=PQC-QKD Hybrid lab" "$3" SUBCA "$inter"

  # The end entity: an ML-DSA-44 key and request made here, signed by the issuing CA under ENDUSER.
  # The OpenSSL built in CI has no openssl.cnf of its own, so req is given a minimal one, as other steps do.
  printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = EJBCA %s end entity\nO = PQC-QKD Hybrid lab\n' "$name" > "$work/req.cnf"
  "$OPENSSL" genpkey -algorithm ML-DSA-44 -out "$work/$ee.key"
  "$OPENSSL" req -config "$work/req.cnf" -new -key "$work/$ee.key" -out "$work/$ee.csr"
  docker cp "$work/$ee.csr" "$NAME:/tmp/$ee.csr" > /dev/null
  quiet ra addendentity --username "$ee" --dn "CN=EJBCA $name end entity,O=PQC-QKD Hybrid lab" --caname "$issuing" --type 1 \
    --token USERGENERATED --certprofile ENDUSER --eeprofile EMPTY --password ee-pass
  quiet createcert --username "$ee" --password ee-pass -c "/tmp/$ee.csr" -f "/tmp/$ee.pem"

  # The two CRLs: one before the end entity is revoked, one after.
  quiet ca createcrl --caname "$issuing"
  quiet ca getcrl --caname "$issuing" -pem -f "/tmp/$name-crl-empty.pem"
  quiet ra revokeendentity --username "$ee" -r 1
  quiet ca createcrl --caname "$issuing"
  quiet ca getcrl --caname "$issuing" -pem -f "/tmp/$name-crl-revoked.pem"

  mkdir -p "$OUT/$name"
  for pair in "$root:0-root" "$inter:1-intermediate" "$issuing:2-issuing"; do
    quiet ca getcacert --caname "${pair%%:*}" -f "/tmp/${pair%%:*}.pem"
    docker cp "$NAME:/tmp/${pair%%:*}.pem" "$work/${pair%%:*}.pem" > /dev/null
    first_pem "$work/${pair%%:*}.pem" CERTIFICATE > "$OUT/$name/${pair#*:}.pem"
  done
  docker cp "$NAME:/tmp/$ee.pem" "$work/$ee.pem" > /dev/null
  first_pem "$work/$ee.pem" CERTIFICATE > "$OUT/$name/3-end-entity.pem"
  for c in crl-empty crl-revoked; do
    docker cp "$NAME:/tmp/$name-$c.pem" "$work/$name-$c.pem" > /dev/null
    first_pem "$work/$name-$c.pem" "X509 CRL" > "$OUT/$name/$c.pem"
  done
  for f in 0-root 1-intermediate 2-issuing 3-end-entity crl-empty crl-revoked; do
    [ -s "$OUT/$name/$f.pem" ] || { echo "EJBCA wrote no $name/$f.pem" >&2; exit 1; }
  done
  made=$((made + 1)); crls=$((crls + 2))
done
echo "EJBCA CE 9.6.3 made $made hierarchies and $crls CRLs"
