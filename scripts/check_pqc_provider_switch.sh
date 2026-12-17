#!/bin/sh
# =====================================================================
# PQC_PROVIDER picks which TLS lane answers at pqc-tls:4433, and nothing but
# `oqs` or `native` is accepted (docker-compose.tls.yml; VERIFICATION_CHECKLIST
# row 4.4g.33; CI job tls-demo).
#
#   sh scripts/check_pqc_provider_switch.sh [client image]
#
# Both lane images must exist first, under the tags compose gives them
# (`make pqc-tls-demo-both`, or `PQC_PROVIDER=<lane> docker compose -f
# docker-compose.tls.yml --profile tls build`); nothing is built or pulled here.
# The client defaults to the native lane's image: OpenSSL 3.5's s_client with the
# default provider alone, so it offers X25519MLKEM768 and nothing an
# oqs-provider adds.
#
# First, five values that are not lanes (an unset one, an empty one, an unknown
# name, the right name in capitals, and the right name with a trailing space)
# must each stop `compose up` with its own message, before any container or
# network exists. Then, for oqs and then native, switching in place:
#
#   * compose brings the lane up and its healthcheck passes;
#   * a separate client container on tls-net completes a TLS 1.3 handshake
#     with pqc-tls:4433 over X25519MLKEM768 and verifies the server's chain
#     against the trust anchor the serving container holds;
#   * what tells the lanes apart must say which lane served it: the
#     certificate's subject and signature, the server command line that
#     s_server's -www page echoes back over the connection, and the provider
#     the lane's own OpenSSL lists X25519MLKEM768 and an oqs-provider-only group
#     under. Each lane must meet its own expectations and fail the other's, so
#     the check cannot pass on a handshake alone.
#
# Exit 0 only if all of that holds; the last line names what was checked.
# =====================================================================
set -eu

cd "$(dirname "$0")/.."

client="${1:-pqcqkd/pqc-tls-demo-native:local}"
net=pqcqkd_tls-net
work=$(mktemp -d)

# --env-file /dev/null: a local .env (made from .env.example for the main
# stack) must not decide what this check sees, in particular for the unset case.
compose() {
    docker compose --env-file /dev/null -f docker-compose.tls.yml --profile tls "$@"
}
# compose with PQC_PROVIDER set to $1, in a subshell: whether an assignment put
# before a shell function's name reaches the commands it runs differs between
# shells, so the variable is exported explicitly instead.
compose_as() {
    _value="$1"
    shift
    (PQC_PROVIDER="$_value"; export PQC_PROVIDER; compose "$@")
}

cleanup() {
    compose_as native down > /dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
# Whichever lane a previous run left up: down needs only a value the file loads with.
compose_as native down > /dev/null 2>&1 || true

fail=0
say() { printf '%s\n' "$*"; }
bad() { say "FAIL  $*"; fail=1; }

nothing_exists() {
    [ -z "$(docker ps -aq --filter name=^pqc-tls$)" ] &&
        [ -z "$(docker network ls -q --filter "name=^${net}$")" ]
}

# --- values that are not lanes -------------------------------------------
# $1 "unset", or "=" and the value to give PQC_PROVIDER; then each fragment
# compose's message must contain. Each attempt runs in a subshell, so the
# variable is set or unset for that attempt alone.
refused=0
refuse() {
    r_how="$1"
    shift
    if [ "$r_how" = unset ]; then
        r_label="PQC_PROVIDER unset"
        (unset PQC_PROVIDER; compose up -d --no-build --pull never) > "$work/refused.txt" 2>&1 && r_rc=0 || r_rc=$?
    else
        r_value="${r_how#=}"
        r_label="PQC_PROVIDER='$r_value'"
        compose_as "$r_value" up -d --no-build --pull never > "$work/refused.txt" 2>&1 && r_rc=0 || r_rc=$?
    fi
    if [ "$r_rc" -eq 0 ]; then
        bad "$r_label: compose up succeeded"
        return
    fi
    for r_want in "$@"; do
        if ! grep -qF "$r_want" "$work/refused.txt"; then
            bad "$r_label: refused without the message \"$r_want\":"
            cat "$work/refused.txt"
            return
        fi
    done
    if ! nothing_exists; then
        bad "$r_label: refused, but left a container or network behind"
        return
    fi
    say "ok    $r_label: refused before anything was created: $(tail -1 "$work/refused.txt" | sed 's/^.*: \(service\|required\)/\1/')"
    refused=$((refused + 1))
}
unset_msg="required variable PQC_PROVIDER is missing a value: set PQC_PROVIDER to oqs or native"
refuse unset "$unset_msg"
refuse "=" "$unset_msg"
for v in wolfssl OQS "oqs "; do
    refuse "=$v" "service \"$v\" not found" "pqc-providers.yml"
done

# --- what each lane must show --------------------------------------------
# $1 lane whose expectations to apply, $2 handshake output, $3 the lane's
# provider listing. Prints one line per expectation; returns 1 if any fails.
meets() {
    m_lane="$1" m_hs="$2" m_prov="$3" m_ok=0
    m_banner=$(grep '^s_server ' "$m_hs" || true)
    for want in "Negotiated TLS1.3 group: X25519MLKEM768" "Verification: OK" "Verify return code: 0 (ok)"; do
        grep -qxF "$want" "$m_hs" || { say "        $m_lane: no \"$want\""; m_ok=1; }
    done
    grep -qxF "  X25519MLKEM768 @ default" "$m_prov" || { say "        $m_lane: X25519MLKEM768 not from the default provider"; m_ok=1; }
    if grep -qF "X25519MLKEM768 @ oqsprovider" "$m_prov"; then say "        $m_lane: X25519MLKEM768 listed under oqsprovider"; m_ok=1; fi
    case "$m_lane" in
        oqs)
            grep -qxF "subject=CN=tls-oqs.pqcqkd.local" "$m_hs" || { say "        $m_lane: subject is not CN=tls-oqs.pqcqkd.local"; m_ok=1; }
            grep -qxF "Peer signature type: rsa_pss_rsae_sha256" "$m_hs" || { say "        $m_lane: not signed with rsa_pss_rsae_sha256"; m_ok=1; }
            case "$m_banner" in
                *" -provider default -provider oqsprovider "*) ;;
                *) say "        $m_lane: the -www banner does not name -provider oqsprovider"; m_ok=1 ;;
            esac
            grep -qxF "oqsprovider: loads" "$m_prov" || { say "        $m_lane: oqsprovider does not load"; m_ok=1; }
            grep -qxF "  p384_mlkem768 @ oqsprovider" "$m_prov" || { say "        $m_lane: no p384_mlkem768 from oqsprovider"; m_ok=1; }
            ;;
        native)
            grep -qxF "subject=O=PQC-QKD Hybrid PoC lab, CN=tls35.pqcqkd.local" "$m_hs" || { say "        $m_lane: subject is not CN=tls35.pqcqkd.local"; m_ok=1; }
            grep -qxF "Peer signature type: mldsa44" "$m_hs" || { say "        $m_lane: not signed with mldsa44"; m_ok=1; }
            case "$m_banner" in
                "s_server "*) case "$m_banner" in *oqsprovider*) say "        $m_lane: the -www banner names oqsprovider"; m_ok=1 ;; esac ;;
                *) say "        $m_lane: no -www banner"; m_ok=1 ;;
            esac
            grep -qxF "oqsprovider: absent" "$m_prov" || { say "        $m_lane: oqsprovider loads"; m_ok=1; }
            ;;
    esac
    return "$m_ok"
}

anchor_of() {
    case "$1" in
        oqs) echo /etc/ssl/certs/server.crt ;;   # self-signed RSA-2048
        native) echo /etc/ssl/demo/root.pem ;;   # the ML-DSA-65 root
    esac
}
other_of() { case "$1" in oqs) echo native ;; native) echo oqs ;; esac; }

served=0
for lane in oqs native; do
    if ! compose_as "$lane" up -d --no-build --pull never --wait --wait-timeout 60 > "$work/up.txt" 2>&1; then
        bad "$lane: compose did not bring the lane up healthy"
        cat "$work/up.txt"
        docker logs pqc-tls 2>&1 | tail -20 || true
        continue
    fi
    image=$(docker inspect --format '{{.Config.Image}}' pqc-tls)
    running=$(docker ps -q --filter label=com.docker.compose.project=pqcqkd \
        --filter label=com.docker.compose.service=pqc-tls | wc -l)
    if [ "$image" != "pqcqkd/pqc-tls-demo-$lane:local" ] || [ "$running" -ne 1 ]; then
        bad "$lane: pqc-tls runs $image in $running container(s)"
        continue
    fi

    if ! anchor=$(docker exec pqc-tls cat "$(anchor_of "$lane")" 2>&1); then
        bad "$lane: the serving container has no $(anchor_of "$lane"), the $lane lane's trust anchor: $anchor"
        continue
    fi
    printf 'GET / HTTP/1.0\r\n\r\n' | docker run --rm -i --network "$net" -e ANCHOR="$anchor" "$client" sh -c '
        printf "%s\n" "$ANCHOR" > /tmp/anchor.pem
        exec openssl s_client -tls1_3 -groups X25519MLKEM768 -CAfile /tmp/anchor.pem -verify_return_error \
            -connect pqc-tls:4433 -ign_eof' > "$work/$lane.hs" 2>&1 || true
    # The lane's own OpenSSL, as its server loads it: with oqs-provider beside
    # the default provider if that loads, else the default provider alone.
    docker exec pqc-tls sh -c '
        if openssl list -providers -provider default -provider oqsprovider > /dev/null 2>&1; then
            echo "oqsprovider: loads"; openssl list -kem-algorithms -provider default -provider oqsprovider
        else
            echo "oqsprovider: absent"; openssl list -kem-algorithms
        fi' > "$work/$lane.prov" 2>&1

    other=$(other_of "$lane")
    if meets "$lane" "$work/$lane.hs" "$work/$lane.prov" > "$work/$lane.meets"; then
        if meets "$other" "$work/$lane.hs" "$work/$lane.prov" > "$work/$lane.other"; then
            bad "$lane: what it served also meets the $other lane's expectations"
        else
            say "ok    PQC_PROVIDER=$lane: pqc-tls:4433 ran $image; X25519MLKEM768, chain verified;" \
                "$(grep '^subject=' "$work/$lane.hs"); $(grep '^Peer signature type:' "$work/$lane.hs");" \
                "$(head -1 "$work/$lane.prov"); and it fails the $other lane's expectations:"
            cat "$work/$lane.other"
            served=$((served + 1))
        fi
    else
        bad "PQC_PROVIDER=$lane:"
        cat "$work/$lane.meets"
        tail -60 "$work/$lane.hs"
    fi
done

if [ "$fail" -ne 0 ] || [ "$served" -ne 2 ] || [ "$refused" -ne 5 ]; then
    exit 1
fi
say "PQC_PROVIDER: oqs and native each served pqc-tls:4433 over X25519MLKEM768, told apart by certificate, banner and provider; $refused values that are not lanes were refused before compose created anything"
