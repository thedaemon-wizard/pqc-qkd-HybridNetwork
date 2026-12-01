#!/bin/sh
# Weekly page-load counts for the public demo (deploy/README.md, "Counting page loads by route"): the last seven
# days of the public site's filtered access log -- no client address, no header, no TLS details in it -- counted
# by route by scripts/count_route_visits.py, and kept as counts only, one file per run, under ~/arm-logs/visits/.
# Run by cron as the deploying user; it reads the log inside the caddy container and writes nothing back there.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
out="$HOME/arm-logs/visits"
mkdir -p "$out"; chmod 700 "$out"
docker exec caddy sh -c 'for f in /data/access/*; do [ -e "$f" ] || continue; case "$f" in *.gz) zcat "$f";; *) cat "$f";; esac; done' \
  | python3 -I "$repo/scripts/count_route_visits.py" --since-days 7 > "$out/$(date -u +%Y-%m-%d).tsv"
