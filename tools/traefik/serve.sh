#!/bin/bash
# Starts one Traefik server for the CI job traefik (VERIFICATION_CHECKLIST row 4.4g.48):
#
#   bash tools/traefik/serve.sh TRAEFIK_BINARY NAME PORT DYNAMIC_CONFIG DIR
#
# It listens on 127.0.0.1:PORT (the entry point "lab"), reads DYNAMIC_CONFIG with its file provider, writes its JSON
# access log to DIR/NAME-access.json (internal services included, since the router's service is noop@internal), its
# own log to DIR/NAME.log and its process id to DIR/NAME.pid, and returns once the port accepts connections. It never
# checks for a new version or sends usage data. TRAEFIK_LAB_CERT and TRAEFIK_LAB_KEY name the certificate and key the
# dynamic configuration reads. Stop it with: kill "$(cat DIR/NAME.pid)".
set -eu
[ "$#" -eq 5 ] || { echo "usage: serve.sh TRAEFIK_BINARY NAME PORT DYNAMIC_CONFIG DIR"; exit 2; }
traefik=$1 name=$2 port=$3 config=$4 dir=$5
mkdir -p "$dir"
rm -f "$dir/$name-access.json"
"$traefik" \
  --entryPoints.lab.address="127.0.0.1:$port" \
  --providers.file.filename="$config" \
  --accessLog=true --accessLog.format=json --accessLog.addInternals=true --accessLog.filePath="$dir/$name-access.json" \
  --global.checkNewVersion=false --global.sendAnonymousUsage=false \
  --log.level=INFO --log.noColor=true > "$dir/$name.log" 2>&1 &
echo $! > "$dir/$name.pid"
i=0
until (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 100 ] || ! kill -0 "$(cat "$dir/$name.pid")" 2>/dev/null; then
    cat "$dir/$name.log"
    echo "$name: Traefik is not listening on 127.0.0.1:$port"
    exit 1
  fi
  sleep 0.1
done
echo "$name: Traefik listening on 127.0.0.1:$port"
