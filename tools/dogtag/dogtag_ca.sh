#!/bin/sh
# Dogtag PKI 11.10.1 (dogtagpki/pki; GPL-2.0-only AND LGPL-2.0-only, its Fedora package says) installs ML-DSA
# certificate authorities and answers the page's certification requests (checklist rows 4.4h.112 and 4.4h.113). CI
# only: the image tools/dogtag/Dockerfile builds runs with no network, and nothing of Dogtag is shipped.
#
# For each ML-DSA set given, in one container: 389 Directory Server, then pkispawn with Dogtag's own sample
# configuration for a CA with ML-DSA system certificates (/usr/share/pki/server/examples/installation/ca-pqc.cfg, its
# ML-DSA-65 changed to the set given, as Dogtag's own CI does for ML-DSA-87), so that the CA signing key, the CA's
# self-signed certificate and its other system certificates are Dogtag's own, made by its NSS database. Then each request
# in <requests-dir> named ee-*.csr is submitted to the CA's enrolment servlet (/ca/ee/ca/profileSubmit, profile
# caMLDSAServerCert) and each named subca-*.csr under caCACert, as an unauthenticated client submits one, and the agent
# (the CA's administrator, caadmin) approves those it accepts; the CA's answer to each refused one, and the CA's own
# reason from its debug log, go to refused.txt. The CA's CRL is updated and fetched before and after ee-ML-DSA-44's
# certificate is revoked with reason keyCompromise, and OpenSSL's OCSP client asks the CA's responder about each
# end-entity certificate. Certificates and CRLs are written as PEM, the OCSP requests and responses as DER, each CA's
# to <out-dir>/<set>/, and the requests are copied to <out-dir>/requests/; no key leaves the container.
#
# usage: dogtag_ca.sh <image> <out-dir> <requests-dir> <set> ...    e.g. dogtag-ci:11.10.1 out requests ML-DSA-65 ML-DSA-87
set -eu
IMAGE=$1
OUT=$2
REQUESTS=$3
shift 3
NAME=dogtag-ci-$$
PROFILE_EE=caMLDSAServerCert
PROFILE_CA=caCACert
mkdir -p "$OUT"
cleanup() { docker rm -f "$NAME" > /dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" --hostname pki.example.com --network none --privileged --tmpfs /tmp --tmpfs /run \
  -e container=docker "$IMAGE" /usr/sbin/init > /dev/null
D() { docker exec "$NAME" "$@"; }
i=0
until D systemctl is-system-running 2> /dev/null | grep -qE '^(running|degraded)$'; do
  i=$((i + 1)); [ "$i" -le 60 ] || { echo "systemd did not start in the Dogtag container" >&2; exit 1; }
  sleep 1
done
D rpm -q dogtag-pki-ca dogtag-pki-server dogtag-jss 389-ds-base nss tomcat | tee "$OUT/versions.txt"
D rpm -q dogtag-pki-ca | grep -qx 'dogtag-pki-ca-11\.10\.1-1\.fc45\.noarch'

# 389 Directory Server on 127.0.0.1:389, as Dogtag's tests/bin/ds-create.sh makes one, with no TLS certificate.
D dscreate create-template /root/ds.inf
D sed -i -e 's/^;instance_name = .*/instance_name = localhost/' -e 's/^;root_password = .*/root_password = Secret.123/' \
  -e 's/^;suffix = .*/suffix = dc=example,dc=com/' -e 's/^;self_sign_cert = .*/self_sign_cert = False/' \
  -e 's/^;create_suffix_entry = .*/create_suffix_entry = True/' /root/ds.inf
D dscreate from-file /root/ds.inf > /dev/null

docker cp "$REQUESTS/." "$NAME:/root/requests/"
# The requests go with what the CAs made of them, so that the set can be read on its own.
mkdir -p "$OUT/requests"
cp "$REQUESTS"/*.csr "$OUT/requests/"

# submit <profile> <csr>: the CA's answer from its enrolment servlet, as XML on one line.
submit() {
  D curl -sS http://localhost:8080/ca/ee/ca/profileSubmit -d "profileId=$1" -d cert_request_type=pkcs10 \
    --data-urlencode "cert_request@/root/requests/$2" -d xml=true
}

for set in "$@"; do
  level=${set#ML-DSA-}
  dir="$OUT/$set"
  mkdir -p "$dir"
  : > "$dir/refused.txt"
  D sh -c "sed -e 's/=65\$/=$level/' -e 's/ML-DSA-65\$/$set/' /usr/share/pki/server/examples/installation/ca-pqc.cfg > /root/ca-$level.cfg"
  D pkispawn -f "/root/ca-$level.cfg" -s CA -D pki_ds_url=ldap://localhost:389 -D pki_enable_access_log=False \
    > "$dir/pkispawn.log" 2>&1 || { tail -40 "$dir/pkispawn.log"; echo "pkispawn did not install the $set CA" >&2; exit 1; }
  D pki-server ca-config-show ca.signing.defaultSigningAlgorithm | tee "$dir/signing-algorithm.txt"
  grep -qx "$set" "$dir/signing-algorithm.txt"
  D sh -c 'rm -rf /root/.dogtag/nssdb && pki-server cert-export ca_signing --cert-file /root/root.pem \
    && pki nss-cert-import --cert /root/root.pem --trust CT,C,C ca_signing > /dev/null \
    && pki pkcs12-import --pkcs12 /root/.dogtag/pki-tomcat/ca_admin_cert.p12 --password Secret.123 > /dev/null'
  D cat /root/root.pem > "$dir/root.pem"
  for cert in sslserver subsystem ca_ocsp_signing ca_audit_signing; do
    D pki-server cert-export "$cert" --cert-file "/root/$cert.pem" > /dev/null
    D cat "/root/$cert.pem" > "$dir/system-$cert.pem"
  done

  revoked=
  for csr in $(D sh -c 'cd /root/requests && ls ee-*.csr subca-*.csr'); do
    case $csr in ee-*) profile=$PROFILE_EE ;; *) profile=$PROFILE_CA ;; esac
    answer=$(submit "$profile" "$csr")
    id=$(printf '%s' "$answer" | sed -n 's|.*<RequestId> *\([0-9][0-9]*\)</RequestId>.*|\1|p')
    if [ -z "$id" ]; then
      reason=$(D sh -c "grep -h 'SEVERE: Unable to parse PKCS #10 request' /var/lib/pki/pki-tomcat/logs/ca/debug.*.log | tail -n 1" \
        | sed 's/^.*SEVERE: //')
      printf '%s %s: %s | %s\n' "$csr" "$profile" "$answer" "$reason" >> "$dir/refused.txt"
      continue
    fi
    serial=$(D pki -U https://localhost:8443 -n caadmin ca-cert-request-approve "$id" --force | sed -n 's/^ *Certificate ID: *\(0x[0-9a-f]*\)$/\1/p')
    [ -n "$serial" ] || { echo "the CA did not issue $csr" >&2; exit 1; }
    D pki -U https://localhost:8443 ca-cert-export "$serial" --output-file "/root/issued.pem" > /dev/null
    D cat /root/issued.pem > "$dir/${csr%.csr}.pem"
    echo "$set CA: $csr under $profile -> $serial"
    if [ "$csr" = ee-ML-DSA-44.csr ]; then revoked=$serial; fi
  done

  getcrl() {
    D pki -U https://localhost:8443 -n caadmin ca-crl-update > /dev/null
    D curl -sS -o /root/crl.der 'http://localhost:8080/ca/ee/ca/getCRL?op=getCRL&crlIssuingPoint=MasterCRL'
    D openssl crl -inform DER -in /root/crl.der > "$dir/$1.pem"
  }
  getcrl crl-empty
  [ -n "$revoked" ] || { echo "the $set CA issued no certificate for ee-ML-DSA-44.csr" >&2; exit 1; }
  D pki -U https://localhost:8443 -n caadmin ca-cert-revoke "$revoked" --reason Key_Compromise --force > /dev/null
  sleep 1
  getcrl crl-revoked

  for ee in "$dir"/ee-*.pem; do
    base=$(basename "$ee" .pem)
    docker cp "$ee" "$NAME:/root/ee.pem"
    D openssl ocsp -issuer /root/root.pem -cert /root/ee.pem -url http://localhost:8080/ca/ocsp -reqout /root/ocsp.req \
      -respout /root/ocsp.resp -noverify > /dev/null 2>&1 || true
    D cat /root/ocsp.req > "$dir/ocsp-$base.req"
    D cat /root/ocsp.resp > "$dir/ocsp-$base.resp"
  done

  D pkidestroy -s CA --remove-logs --remove-conf --force > /dev/null
  D rm -rf /root/.dogtag
  echo "Dogtag PKI 11.10.1 made the $set CA: $(ls "$dir" | grep -c '^ee-.*\.pem$') end-entity and $(ls "$dir" | grep -c '^subca-.*\.pem$') CA certificates, two CRLs, $(grep -c . "$dir/refused.txt") refusals"
done
