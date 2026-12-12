#!/bin/sh
# One NetBird peer of the CI job netbird-mlkem (VERIFICATION_CHECKLIST row 3.7), run in the job's peer image with the
# client binary mounted read-only at /opt/netbird/netbird. Its one argument is the mode: "strict" (ML-KEM on,
# --pq-mlkem-strict) or "off" (the default, classic WireGuard). The setup key is a file mounted read-only, so it is
# in no argument and no environment variable. Userspace WireGuard (wireguard-go, NB_WG_KERNEL_DISABLED), so nothing
# depends on the host's kernel module, and `wg` reads the interface over its UAPI socket. DNS is left to Docker
# (--disable-dns): the peers find the server by its name on the job's network.
set -eu
mode=${1:?usage: peer.sh strict|off}
case "$mode" in
  strict) pq="--enable-pq-mlkem --pq-mlkem-strict" ;;
  off) pq="" ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac
export NB_WG_KERNEL_DISABLED=true NB_PQ_MLKEM_LOG_LEVEL=debug
# shellcheck disable=SC2086
exec /opt/netbird/netbird up --foreground-mode --log-level debug --log-file console \
  --management-url http://netbird-server:80 --setup-key-file /run/nbmlkem/setup-key \
  --hostname "$(hostname)" --disable-dns --disable-ipv6 $pq
