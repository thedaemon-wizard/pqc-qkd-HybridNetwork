#!/usr/bin/env bash
# OpenSSH as four distribution releases ship it, each a client and a server of every other with its defaults: which key
# exchange the client's debug output names (VERIFICATION_CHECKLIST row 4.4m.3). The result must be expected.tsv.
#
#   tools/ssh-skew/run.sh OUT_DIR
#
# Each release runs in its own container, on a docker network with no way out; the clients stop at authentication.
set -euo pipefail
out="$1"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$out"
# Ubuntu 22.04, Debian 12, Ubuntu 24.04 and Debian 13; the package is the one their archives have today.
releases="8.9p1=ubuntu@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f
9.2p1=debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
9.6p1=ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
10.0p2=debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
versions=""; for r in $releases; do versions="$versions ${r%%=*}"; done
trap 'for v in $versions; do docker rm -f "ssh-skew-$v"; done > /dev/null 2>&1; docker network rm ssh-skew > /dev/null 2>&1 || true' EXIT
pids=""
for r in $releases; do
  printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends openssh-server openssh-client > /dev/null && mkdir -p /run/sshd\n' "${r#*=}" \
    | docker build -q -t "ssh-skew:${r%%=*}" - > /dev/null & pids="$pids $!"
done
for p in $pids; do wait "$p"; done
docker network create --internal ssh-skew > /dev/null
for v in $versions; do
  docker run -d --name "ssh-skew-$v" --network ssh-skew "ssh-skew:$v" sh -c 'ssh-keygen -A > /dev/null && exec /usr/sbin/sshd -D' > /dev/null
  docker exec "ssh-skew-$v" ssh -V 2>&1 | tee -a "$out/versions.txt" | grep -q "^OpenSSH_$v "
done
{
  printf '# client\tserver\tkey exchange\n'
  for client in $versions; do
    for server in $versions; do
      kex=""
      for _ in 1 2 3 4 5; do
        kex="$(docker exec "ssh-skew-$client" ssh -v -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "ssh-skew-$server" true 2>&1 \
          | tr -d '\r' | sed -n 's/^debug1: kex: algorithm: //p' || true)"
        [ -n "$kex" ] && break; sleep 1
      done
      printf '%s\t%s\t%s\n' "$client" "$server" "$kex"
    done
  done
} > "$out/kex.tsv"
cat "$out/kex.tsv"
diff -u "$here/expected.tsv" "$out/kex.tsv"
