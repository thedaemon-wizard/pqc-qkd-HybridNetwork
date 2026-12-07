#!/bin/sh
# What a TLS 1.3 server does with a ClientHello whose x25519 key share is the X25519 part of its X25519MLKEM768 share,
# and with one that offers x25519 twice (checklist row 4.4g.24). Run from services/webui-frontend, with the server up:
#
#   sh ../../tools/tls/key_share_reuse.sh PEER PORT KEYLOG REUSE_EXPECT DUPLICATE_EXPECT
#
# It runs src/lib/tls/keyShareReuse.test.ts against 127.0.0.1:PORT, the server's key log at KEYLOG, expecting the
# reused ClientHello to get REUSE_EXPECT and the duplicate one DUPLICATE_EXPECT ("hybrid", "x25519", "retry",
# "alert:<description>" or "closed"), and the independent one the hybrid. Each run appends a line to
# $RUNNER_TEMP/key-share-reuse.jsonl, which tools/tls/key_share_reuse_table.py prints as the job's table.
set -eu
[ "$#" -eq 5 ] || { echo "usage: key_share_reuse.sh PEER PORT KEYLOG REUSE_EXPECT DUPLICATE_EXPECT"; exit 2; }
dir=${RUNNER_TEMP:-/tmp}
out="$dir/key-share-reuse-$1.txt"
NO_COLOR=1 TLS_PEER="$1" TLS_INTEROP_PORT="$2" TLS_KEYLOG="$3" TLS_REUSE_EXPECT="$4" TLS_DUPLICATE_EXPECT="$5" \
  TLS_REUSE_RECORD="$dir/key-share-reuse.jsonl" npx vitest run src/lib/tls/keyShareReuse.test.ts > "$out" 2>&1 \
  || { cat "$out"; echo "$1: the key-share reuse check did not pass"; exit 1; }
cat "$out"
sed -E 's/\x1b\[[0-9;]*m//g' "$out" | grep -qE "Tests +3 passed" || { echo "$1: the key-share reuse check did not run all three"; exit 1; }
