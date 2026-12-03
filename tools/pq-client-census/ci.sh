#!/bin/sh
# Checklist row 1.30 (CI job tls-demo): nginx with the pqcensus log format (nginx.conf here), three kinds of client,
# each against a fresh server and log, and the totals census.py must give for each:
#   chrome     the runner's Google Chrome, headless: every handshake offers a post-quantum group and ML-DSA, and uses
#              X25519MLKEM768;
#   openssl35  the OpenSSL 3.5 in the nginx image, with its defaults: the same, one handshake;
#   classical  the runner's OpenSSL told to offer X25519 and P-256 and classical schemes only: none of them, X25519 used.
#
#   sh tools/pq-client-census/ci.sh <nginx image> <work dir>
set -eu
image=${1:?usage: ci.sh <nginx image> <work dir>}
work=${2:?usage: ci.sh <nginx image> <work dir>}
here=$(cd "$(dirname "$0")" && pwd)
port=18443
request='GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
mkdir -p "$work/certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout "$work/certs/key.pem" -out "$work/certs/cert.pem" \
  -subj /CN=localhost -days 1 -nodes -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 "$work/certs/key.pem" "$work/certs/cert.pem"

serve() {
  mkdir -p "$work/$1"
  chmod 777 "$work/$1"
  docker run -d --rm --name "pqcensus-$1" -p "127.0.0.1:$port:8443" -v "$here/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$work/certs:/certs:ro" -v "$work/$1:/logs" "$image" > /dev/null
  i=0
  until curl -sk -o /dev/null "https://localhost:$port/ready"; do
    i=$((i + 1)); [ "$i" -lt 60 ] || { echo "nginx did not start"; docker logs "pqcensus-$1"; exit 1; }; sleep 0.5
  done
}
stop() { sleep 1; docker stop "pqcensus-$1" > /dev/null; }

serve chrome
google-chrome --version
google-chrome --headless=new --no-sandbox --user-data-dir="$work/chrome-profile" --ignore-certificate-errors \
  --dump-dom "https://localhost:$port/" > /dev/null 2>&1
stop chrome

serve openssl35
docker run --rm --network host --entrypoint openssl "$image" version
printf "$request" | docker run --rm -i --network host --entrypoint openssl "$image" \
  s_client -quiet -connect "localhost:$port" -servername localhost > /dev/null 2>&1
stop openssl35

serve classical
openssl version
printf "$request" | openssl s_client -quiet -connect "localhost:$port" -servername localhost -groups X25519:P-256 \
  -sigalgs ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:ed25519 > /dev/null 2>&1
stop classical

python3 - "$here/census.py" "$work" <<'PY'
import json, subprocess, sys
census, work = sys.argv[1], sys.argv[2]
def run(phase):
    out = subprocess.run([sys.executable, census, f"{work}/{phase}/access.jsonl"], check=True, capture_output=True, text=True)
    return json.loads(out.stdout)
bad = []
for phase in ("chrome", "openssl35", "classical"):
    t = run(phase)
    print(phase, json.dumps(t))
    n = t["handshakes"]
    if n < 1:
        bad.append(f"{phase}: no handshake logged")
        continue
    if phase == "openssl35" and n != 1:
        bad.append(f"{phase}: {n} handshakes, not 1")
    want_pq = 0 if phase == "classical" else n
    for key in ("offered_pq_group", "used_pq_group", "offered_mldsa"):
        if t[key] != want_pq:
            bad.append(f"{phase}: {key} is {t[key]}, not {want_pq}")
    want_group = {"X25519": n} if phase == "classical" else {"X25519MLKEM768": n}
    if t["groups_used"] != want_group:
        bad.append(f"{phase}: groups used {t['groups_used']}, not {want_group}")
    if t["resumed"] or t["schemes_not_logged"] or t["not_tls"] or t["unreadable_lines"]:
        bad.append(f"{phase}: unexpected counts {t}")
print("\n".join(bad) if bad else "pq-client-census: the totals are the known answers for all three clients")
sys.exit(1 if bad else 0)
PY
