#!/usr/bin/env bash
# Every pair of four Go builds and OpenSSL 3.5, each a TLS 1.3 client and server with its defaults, on this host's
# loopback address: which group the ServerHello names (VERIFICATION_CHECKLIST row 4.4g.53). The result must be
# expected.tsv, line for line.
#
#   tools/go-skew/run.sh GOLANG_IMAGE OPENSSL_IMAGE OUT_DIR
#
# GOLANG_IMAGE is the official golang image CI pins by digest; its go command fetches the two older toolchains, each
# checked against Go's checksum database. The builds:
#   go1.23.12           Go 1.23, whose default hybrid is the draft X25519Kyber768Draft00 (0x6399)
#   go1.24.13           Go 1.24, the first with X25519MLKEM768 (0x11ec), and without the draft
#   go1.27.5            the release the group-choice model's Go client is
#   go1.27.5-line1.23   the same toolchain on a main module whose go line still says 1.23, which sets Go's
#                       compatibility default tlsmlkem=0
set -euo pipefail
golang="$1"; openssl="$2"; out="$3"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
builds="go1.23.12 go1.24.13 go1.27.5 go1.27.5-line1.23"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/go -e CGO_ENABLED=0 \
  -v "$here:/src:ro" -v "$out:/out" "$golang" sh -euc '
    for build in '"$builds"'; do
      toolchain="${build%-line*}"
      case "$build" in *-line*) line="${build#*-line}" ;; *) line="${toolchain#go}"; line="${line%.*}" ;; esac
      mkdir -p "/tmp/$build" && cp /src/main.go /src/go.mod "/tmp/$build/" && cd "/tmp/$build"
      sed -i "s/^go 1\.23$/go $line/" go.mod
      GOTOOLCHAIN="$toolchain" go build -o "/out/$build" .
      go version "/out/$build"
    done' | tee "$out/builds.txt"
for build in $builds; do grep -qE "^/out/$build: ${build%-line*}\$" "$out/builds.txt"; done

port=4480; addrs=""; pids=""
trap 'kill $pids 2> /dev/null || true; docker rm -f go-skew-openssl > /dev/null 2>&1 || true' EXIT
for build in $builds; do
  "$out/$build" serve "localhost:$port" & pids="$pids $!"
  addrs="$addrs $build=$port"; port=$((port + 1))
done
docker run -d --name go-skew-openssl --network host --entrypoint sh "$openssl" -c "
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj /CN=localhost 2> /dev/null
  exec openssl s_server -accept localhost:$port -cert /tmp/c.pem -key /tmp/k.pem -quiet" > /dev/null
addrs="$addrs openssl-3.5=$port"
docker exec go-skew-openssl openssl version | tee "$out/openssl.txt" | grep -q '^OpenSSL 3\.5\.'
for a in $addrs; do
  for _ in $(seq 1 50); do (echo > "/dev/tcp/localhost/${a#*=}") 2> /dev/null && break; sleep 0.2; done
done

{
  printf '# client\tserver\tgroup\tHelloRetryRequests\n'
  for a in $addrs; do
    for client in $builds; do printf '%s\t%s\t%s\n' "$client" "${a%=*}" "$("$out/$client" dial "localhost:${a#*=}" | tr ' ' '\t')"; done
    # s_client -brief names the group and has no word on a retry; -msg shows the HelloRetryRequest as a second ServerHello.
    docker exec go-skew-openssl sh -c "openssl s_client -connect localhost:${a#*=} -tls1_3 -msg < /dev/null 2>&1" > "$out/s_client.txt" || true
    group="$(sed -nE 's/^(Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key): ([A-Za-z0-9-]+).*/\2/p' "$out/s_client.txt" | head -1)"
    printf 'openssl-3.5\t%s\t%s\t%s\n' "${a%=*}" "$group" "$(($(grep -c '^<<< TLS 1.3, Handshake .*, ServerHello' "$out/s_client.txt") - 1))"
  done
} | sed -e 's/0x6399/X25519Kyber768Draft00/; s/0x11ec/X25519MLKEM768/; s/0x001d/x25519/; s/0x0018/secp384r1/' -e 's/\tX25519\t/\tx25519\t/' > "$out/groups.tsv"
cat "$out/groups.tsv"
diff -u "$here/expected.tsv" "$out/groups.tsv"
