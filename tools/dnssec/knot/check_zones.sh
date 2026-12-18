#!/bin/sh
# Runs inside the image of tools/dnssec/knot/Dockerfile, with no network (row 4.4j.11), over the zones the DNSSEC lab's
# code wrote (services/webui-frontend/src/lib/dnssec/dnssecExport.test.ts), mounted read-only at $1: the 84 that BIND,
# ldns and jdnssec-tools read (tools/dnssec/check_zones.sh). For each case of cases.tsv it runs Knot DNS 3.6.3's
# kzonecheck and prints "=== <case> knot <exit status>" and its output with "| " before each line, which
# tools/dnssec/knot/kzonecheck_agrees.py reads and compares with what the page's validator said.
#
#   knot  kzonecheck -v -d on -o lab.example. -t <time> <zone>: the zone's semantic checks and, -d on, its DNSSEC
#         validation (knot_dnssec_validate_zone, the code kzonesign -v and knotd's dnssec-validation run) at the
#         validator's time: every RRset's RRSIGs under the zone's own DNSKEYs, the DNSKEY RRset's under a key with the
#         Secure Entry Point flag, and the NSEC or NSEC3 chain. It takes no DS. -v has it say "No error found" of a zone
#         it accepts, and why it could not load one it does not.
set -u
dir=$1
tab=$(printf '\t')
echo "=== versions"
kzonecheck -V 2>&1 | sed 's/^/| /'
tail -n +2 "$dir/cases.tsv" | while IFS="$tab" read -r case alg tamper page now rest; do
  printf '=== %s knot ' "$case"
  out=$(kzonecheck -v -d on -o lab.example. -t "$now" "$dir/$case.zone" 2>&1)
  printf '%s\n' "$?"
  printf '%s\n' "$out" | sed 's/^/| /'
done
echo "=== end"
