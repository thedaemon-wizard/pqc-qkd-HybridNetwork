#!/bin/sh
# Two charon daemons of strongSwan 6.2.0 authenticate each other in IKEv2 with end-entity certificates /ca issued (CI
# job images, checklist row 4.4h.99). An observation of certificates and signature authentication only: the IKE_SA
# negotiates the IPsec lane's proposal, ECP-256 and then ML-KEM-768 (RFC 9370), with no PPK, and no child SA (RFC
# 6023, childless = force), so nothing is installed in a kernel.
#
#   ike_pair.sh requests <image> <dir>
#       pki --gen and pki --req make alice's and bob's keys and requests in <dir>/ml-dsa (ML-DSA-65) and
#       <dir>/composite (ML-DSA-65 with ECDSA P-384, RFC 10073's id-MLDSA65-ECDSA-P384-SHA512).
#   (then services/webui-frontend/src/lib/pki/strongswanIkeExport.test.ts, with STRONGSWAN_IKE_DIR=<dir>, has /ca
#   check each request and issue its certificate, and writes /ca's three CA certificates beside them)
#   ike_pair.sh run <image> <dir>
#       for each kind, starts bob and alice in two containers of <image> on a Docker network of their own, with
#       tools/strongswan-pki/ike/strongswan.conf (compsigs loaded, max_packet raised), /ca's root, intermediate and
#       issuing CA as trusted CA certificates (charon takes only the self-signed root as the anchor), and alice
#       initiates; prints, for each side, whether the IKE_SA is established, the proposal, the signature scheme
#       charon logs for the peer's authentication, the largest message it reassembled, and charon's refusal if there
#       is one. A third pair, ml-dsa-other-ca, has bob trust the composite kind's CAs instead, and must be refused.
#       The step that runs this compares its output with what is pinned.
#
# The keys are made for the run in <dir> and never leave it.
set -eu
cmd=${1:?usage: ike_pair.sh requests|run <image> <dir>}
image=${2:?image}
dir=${3:?dir}
here=$(cd "$(dirname "$0")" && pwd)
dn() { echo "O=PQC-QKD Hybrid PoC lab, OU=strongSwan IKEv2, CN=$1 $2"; }
type_of() { case $1 in ml-dsa) echo mldsa65 ;; composite) echo mldsa65+ecdsa384 ;; esac; }
KINDS="ml-dsa composite"
PROPOSAL=aes256gcm16-prfsha384-ecp256-ke1_mlkem768

case $cmd in
requests)
	for kind in $KINDS; do
		mkdir -p "$dir/$kind"
		docker run --rm --network none --user "$(id -u):$(id -g)" -v "$(cd "$dir/$kind" && pwd):/out" \
			--entrypoint sh "$image" -c "
				set -e
				umask 077
				for peer in alice bob; do
					pki --gen --type $(type_of "$kind") --outform pem > /out/\$peer.key
					pki --req --in /out/\$peer.key --dn \"O=PQC-QKD Hybrid PoC lab, OU=strongSwan IKEv2, CN=\$peer $kind\" \
						--outform pem > /out/\$peer-request.pem
				done"
	done
	echo "pki made alice's and bob's keys and requests: $KINDS"
	;;
run)
	net=swanpki-ike
	cleanup() {
		for kind in $KINDS ml-dsa-other-ca; do docker rm -f "swanpki-alice-$kind" "swanpki-bob-$kind" > /dev/null 2>&1 || true; done
		docker network rm "$net" > /dev/null 2>&1 || true
	}
	trap cleanup EXIT
	docker network create "$net" > /dev/null
	status=0
	# <label> <kind> <the kind whose CA certificates bob trusts>
	pair() {
		label=$1 kind=$2 trust=$3
		d=$(cd "$dir/$kind" && pwd)
		w="$dir/run-$label"
		mkdir -p "$w"
		w=$(cd "$w" && pwd)
		for peer in alice bob; do
			other=$([ "$peer" = alice ] && echo bob || echo alice)
			ca=$([ "$peer" = bob ] && echo "$trust" || echo "$kind")
			s="$w/$peer-swanctl"
			mkdir -p "$s/x509" "$s/x509ca" "$s/private"
			cp "$d/$peer-cert.pem" "$s/x509/"
			cp "$dir/$ca/ca-0.pem" "$dir/$ca/ca-1.pem" "$dir/$ca/ca-2.pem" "$s/x509ca/"
			cp "$d/$peer.key" "$s/private/"
			remote=$([ "$peer" = alice ] && echo "remote_addrs = swanpki-bob-$label" || echo "remote_addrs = %any")
			cat > "$s/swanctl.conf" <<CONF
connections {
    $kind {
        version = 2
        $remote
        proposals = $PROPOSAL
        childless = $([ "$peer" = alice ] && echo force || echo allow)
        send_cert = always
        local {
            auth = pubkey
            certs = $peer-cert.pem
            id = "$(dn "$peer" "$kind")"
        }
        remote {
            auth = pubkey
            id = "$(dn "$other" "$kind")"
        }
    }
}
CONF
		done
		for peer in bob alice; do
			docker run -d --name "swanpki-$peer-$label" --network "$net" --cap-add NET_ADMIN \
				-v "$w/$peer-swanctl:/etc/swanctl:ro" -v "$here/ike/strongswan.conf:/etc/strongswan.conf:ro" \
				--entrypoint sh "$image" -c '
					/usr/local/libexec/ipsec/charon &
					for i in $(seq 1 100); do [ -S /var/run/charon.vici ] && break; sleep 0.1; done
					swanctl --load-all
					wait' > /dev/null
		done
		for peer in bob alice; do
			for i in $(seq 1 100); do
				docker exec "swanpki-$peer-$label" swanctl --list-conns 2>/dev/null | grep -q "^$kind:" && break
				sleep 0.1
			done
		done
		docker exec "swanpki-alice-$label" swanctl --initiate --ike "$kind" --timeout 30 > "$w/initiate.log" 2>&1 || true
		for peer in alice bob; do
			other=$([ "$peer" = alice ] && echo bob || echo alice)
			sa=$(docker exec "swanpki-$peer-$label" swanctl --list-sas --raw 2>/dev/null || true)
			docker logs "swanpki-$peer-$label" > "$w/$peer-charon.log" 2>&1
			state=no
			case $sa in *"state=ESTABLISHED"*) state=yes ;; esac
			proposal=$(printf '%s' "$sa" | sed -n 's/.*\(encr-alg=[^ ]*\) .*\(prf-alg=[^ ]*\) \(dh-group=[^ ]*\) \(ake1=[^ ]*\).*/\1 \2 \3 \4/p')
			scheme=$(sed -n "s/.*authentication of '$(dn "$other" "$kind")' with \(.*\) successful$/\1/p" "$w/$peer-charon.log" | head -n 1)
			echo "$label $peer: IKE_SA established: $state; ${proposal:-no proposal}; authenticated $other with ${scheme:-nothing}"
			size=$(sed -n 's/.*reassembled fragmented IKE message (\([0-9]*\) bytes)$/\1/p' "$w/$peer-charon.log" | tail -n 1)
			if [ -n "$size" ]; then
				echo "  $label $peer: the largest message it reassembled: $size bytes"
			fi
			# What it must not do: offer or use a PPK (RFC 8784), or set up a child SA.
			if grep -qE "USE_PPK|PPK_IDENTITY|CHILD_SA .* established" "$w/$peer-charon.log"; then
				echo "  $label $peer: a PPK or a child SA appears in charon's log"
				status=1
			fi
			if [ "$state" != yes ] || [ -z "$scheme" ]; then
				grep -E "AUTHENTICATION_FAILED|no trusted|no issuer|issuer is|violates|signature validation failed|NO_PROPOSAL|exceeds the maximum" \
					"$w/$peer-charon.log" | sed 's/^[0-9]*\[[A-Z]*\] //' | sort -u | sed "s/^/  $label $peer refused: /"
			fi
		done
		docker rm -f "swanpki-alice-$label" "swanpki-bob-$label" > /dev/null
	}
	pair ml-dsa ml-dsa ml-dsa
	pair composite composite composite
	# The check is worth its green only if it can go red: bob trusting the composite CAs must refuse alice's ML-DSA
	# certificate, whose issuer it does not know.
	pair ml-dsa-other-ca ml-dsa composite
	exit "$status"
	;;
*)
	echo "usage: ike_pair.sh requests|run <image> <dir>" >&2
	exit 2
	;;
esac
