#!/bin/sh
# strongSwan 6.2.0's pki makes certificates, requests and CRLs for /ca's checks to read (CI job images, checklist row
# 4.4h.98), written to <out>:
#
#   mldsa/       a hierarchy of /ca's shape: a root (ML-DSA-87), an intermediate CA (ML-DSA-65, pathLen 1), an
#                issuing CA (ML-DSA-65, pathLen 0) and an end entity (ML-DSA-44), each tier but the root issued from
#                the PKCS#10 request it made with its own key (pki --req, then pki --issue --type pkcs10), and two
#                CRLs of the issuing CA (pki --signcrl), one with no entry and the next listing the end entity for
#                keyCompromise;
#   composite/   for each of RFC 10073's eighteen composites, by pki --gen's name: <name>-root.pem, a self-signed CA
#                certificate (pki --self --ca), <name>-request.pem, a request made with the same key, and
#                <name>-end-entity.pem, an end entity the ML-DSA issuing CA issues from that request.
#
# A composite cannot be a CA below a root here: strongSwan 6.2.0's pki --issue and --signcrl load the CA's key with the
# type of the CA certificate's public key, and in 6.2.0 no plugin registers a loader of a composite private key from a
# file (the pem and pkcs8 plugins register them on strongSwan's master from b8dabfa and b969ce4, 2026-12-11, after the
# release). The last step tries it, and fails the script if it ever succeeds, so that a later pin that can sign as a
# composite CA is noticed and these hierarchies grow composite tiers.
#
# Run in the strongSwan node image (nodes/strongswan/Dockerfile), whose pki loads the openssl, ml and compsigs plugins:
#
#     docker run --rm --network none -v <out>:/out -v <repo>/tools/strongswan-pki:/t:ro --entrypoint sh <image> \
#       /t/make_hierarchies.sh /out
#
# The private keys stay in a temporary directory removed on exit; only certificates, requests and CRLs reach <out>.
set -eu
out=${1:?usage: make_hierarchies.sh <out-dir>}
keys=$(mktemp -d)
trap 'rm -rf "$keys"' EXIT
dn() { echo "O=PQC-QKD Hybrid PoC lab, OU=strongSwan, CN=$1"; }

# --- mldsa/ ---------------------------------------------------------------------------------------------------------
d="$out/mldsa"; k="$keys/mldsa"
mkdir -p "$d" "$k"
i=0
for type in mldsa87 mldsa65 mldsa65 mldsa44; do
	pki --gen --type "$type" --outform pem > "$k/$i.key"
	i=$((i + 1))
done
pki --self --in "$k/0.key" --dn "$(dn "root CA")" --ca --lifetime 365 --outform pem > "$d/0-root.pem"
issue() { # <tier> <file stem> <common name> <issuer stem> <issuer tier> <days> [pki --issue options]
	tier=$1 stem=$2 cn=$3 parent=$4 parenttier=$5 days=$6; shift 6
	pki --req --in "$k/$tier.key" --dn "$(dn "$cn")" --outform pem > "$d/$stem-request.pem"
	pki --issue --type pkcs10 --in "$d/$stem-request.pem" --cacert "$d/$parent.pem" --cakey "$k/$parenttier.key" \
		--lifetime "$days" "$@" --outform pem > "$d/$stem.pem"
}
issue 1 1-intermediate "intermediate CA" 0-root 0 270 --ca --pathlen 1
issue 2 2-issuing "issuing CA" 1-intermediate 1 180 --ca --pathlen 0
issue 3 3-end-entity "end entity" 2-issuing 2 30
pki --signcrl --cacert "$d/2-issuing.pem" --cakey "$k/2.key" --lifetime 7 --outform pem > "$d/crl-empty.pem"
pki --signcrl --cacert "$d/2-issuing.pem" --cakey "$k/2.key" --lifetime 7 --lastcrl "$d/crl-empty.pem" \
	--reason key-compromise --cert "$d/3-end-entity.pem" --outform pem > "$d/crl-revoked.pem"

# --- composite/ -----------------------------------------------------------------------------------------------------
c="$out/composite"
mkdir -p "$c"
n=0
for type in mldsa44+rsa2048pss mldsa44+rsa2048pkcs15 mldsa44+ed25519 mldsa44+ecdsa256 \
	mldsa65+rsa3072pss mldsa65+rsa3072pkcs15 mldsa65+rsa4096pss mldsa65+rsa4096pkcs15 mldsa65+ecdsa256 \
	mldsa65+ecdsa384 mldsa65+ecdsa256bp mldsa65+ed25519 mldsa87+ecdsa384 mldsa87+ecdsa384bp mldsa87+ed448 \
	mldsa87+rsa3072pss mldsa87+rsa4096pss mldsa87+ecdsa521; do
	key="$keys/composite-$type.key"
	pki --gen --type "$type" --outform pem > "$key"
	pki --self --in "$key" --dn "$(dn "$type root CA")" --ca --lifetime 365 --outform pem > "$c/$type-root.pem"
	pki --req --in "$key" --dn "$(dn "$type end entity")" --outform pem > "$c/$type-request.pem"
	pki --issue --type pkcs10 --in "$c/$type-request.pem" --cacert "$d/2-issuing.pem" --cakey "$k/2.key" \
		--lifetime 30 --outform pem > "$c/$type-end-entity.pem"
	n=$((n + 1))
done

# --- a composite CA's key, which 6.2.0 cannot load --------------------------------------------------------------------
if pki --issue --type pkcs10 --in "$d/3-end-entity-request.pem" --cacert "$c/mldsa65+ecdsa384-root.pem" \
	--cakey "$keys/composite-mldsa65+ecdsa384.key" --outform pem > /dev/null 2> "$keys/composite-ca.err"; then
	echo "pki --issue signed under a composite CA: give these hierarchies composite tiers" >&2
	exit 1
fi
grep -q "^loading CA private key failed$" "$keys/composite-ca.err" || { cat "$keys/composite-ca.err" >&2; exit 1; }

version=$(pki -h 2>&1 | sed -n 's/^strongSwan \([^ ]*\) PKI tool$/\1/p')
echo "strongSwan $version's pki made an ML-DSA hierarchy, its 3 requests and 2 CRLs, and $n composites' self-signed" \
	"CA certificates, requests and end entities; a composite CA's key it cannot load (loading CA private key failed)"
