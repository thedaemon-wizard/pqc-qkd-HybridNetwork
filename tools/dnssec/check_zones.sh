#!/bin/sh
# Runs inside the image of tools/dnssec/Dockerfile, with no network, over the zones the DNSSEC lab's code wrote
# (services/webui-frontend/src/lib/dnssec/dnssecExport.test.ts), mounted read-only at $1. For each case of cases.tsv it
# runs the three zone checkers and prints, for each, a line "=== <case> <tool> <exit status>" and the tool's output with
# "| " before each line; tools/dnssec/zone_tools_agree.py reads that and compares it with what the page's validator said.
#
#   bind     dnssec-verify -x -o lab.example. <zone>: is every RRset signed, by each algorithm of the DNSKEY RRset, with
#            the DNSKEY RRset signed by the KSK (-x: not by the ZSK too), and is the NSEC chain whole. It takes no DS.
#   ldns     ldns-verify-zone -k <DS file> -t <time> <zone>: the same, at the validator's time, and the zone's DNSKEY
#            RRset trusted only through the DS it is given. Not for algorithm 18, which ldns 1.9.2 does not have.
#   jdnssec  jdnssec-tools verifyzone -t <time> <zone>: every RRset's signatures at that time. It takes no DS.
set -u
dir=$1
jar=/opt/dnssec/jdnssec-tools-0.22.1.jar
run() {
  printf '=== %s %s ' "$1" "$2"
  shift 2
  out=$("$@" 2>&1)
  printf '%s\n' "$?"
  printf '%s\n' "$out" | sed 's/^/| /'
}
echo "=== versions"
dnssec-verify -V 2>&1 | sed 's/^/| /'
ldns-verify-zone -v 2>&1 | sed 's/^/| /'
java -version 2>&1 | head -1 | sed 's/^/| /'
tab=$(printf '\t')
tail -n +2 "$dir/cases.tsv" | while IFS="$tab" read -r case alg tamper page now rest; do
  run "$case" bind dnssec-verify -x -o lab.example. "$dir/$case.zone"
  if [ "$alg" = 18 ]; then
    printf '=== %s ldns skipped\n| ldns 1.9.2 has no algorithm 18\n' "$case"
  else
    run "$case" ldns ldns-verify-zone -k "$dir/$case.ds" -t "$now" "$dir/$case.zone"
  fi
  run "$case" jdnssec java -jar "$jar" verifyzone -t "$now" "$dir/$case.zone"
done
echo "=== end"
