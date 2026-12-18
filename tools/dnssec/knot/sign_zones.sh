#!/bin/sh
# Runs inside the image of tools/dnssec/knot/Dockerfile, with no network (row 4.4j.10). Knot DNS 3.6.3's kzonesign signs
# the DNSSEC lab's zone, lab.example., which the page's code wrote unsigned (src/lib/dnssec/knotInterop.test.ts with
# KNOT_UNSIGNED_DIR), mounted read-only at $1: once for each of the page's four algorithms (8, 13, 15 and 18) with NSEC
# and once with NSEC3 (Knot's defaults, which are RFC 9276's: no extra iterations, no salt, no Opt-Out), each time with
# keys Knot makes then, a KSK and a ZSK, in a KASP database of its own under /tmp that nothing else reads and that goes
# when the container does, as if at the time $3 (seconds since 1970, kzonesign -t). For each case it writes to $2:
#
#   <case>.zone   the zone kzonesign signed (its own zone file format);
#   <case>.ds     the DS of the KSK with SHA-256, which a parent would publish (keymgr's "ds sha256");
#   <case>.keys   the keys keymgr lists (ids, tags, algorithm, timers: no private key);
#
# and a line of cases.tsv. Then kzonecheck checks the zone kzonesign signed, with its DNSSEC checks on, at that time.
# It prints "=== <case> <tool> <exit status>" and each tool's output with "| " before each line; the step fails if any
# tool fails. No private key leaves the container.
#
# kzonesign runs the signing code knotd runs (knot_dnssec_zone_sign). The zone has no keys at first, so it says "no keys
# are available", then makes the zone's first KSK and ZSK and signs: the exception its main.c makes for a zone's first
# signing. The policy sets the algorithm, NSEC3 on or off, and no CDS or CDNSKEY (cds-cdnskey-publish: none; by default
# Knot publishes them for a KSK awaiting its DS, which the lab's model has no type for); everything else is Knot's
# default: a KSK and a ZSK, the RSA ones of 2048 bits, RRSIGs valid from 90 minutes before the time to 14 days after it.
#
#   sign_zones.sh <dir holding lab.example.zone> <out dir> <time>
set -u
in=$1
out=$2
now=$3
failed=0
run() {
  label=$1
  shift
  text=$("$@" 2>&1)
  status=$?
  printf '=== %s %s\n' "$label" "$status"
  printf '%s\n' "$text" | sed 's/^/| /'
  [ "$status" = 0 ] || failed=1
}
echo "=== versions"
kzonesign -VV 2>&1 | sed 's/^/| /'
keymgr -V 2>&1 | sed 's/^/| /'
kzonecheck -V 2>&1 | sed 's/^/| /'
printf 'case\talgorithm\tmnemonic\tdenial\tnow\n' > "$out/cases.tsv"
for spec in 8:rsasha256 13:ecdsap256sha256 15:ed25519 18:mldsa44; do
  alg=${spec%%:*}
  name=${spec#*:}
  for denial in nsec nsec3; do
    case=$alg-$denial
    w=/tmp/knot/$case
    mkdir -p "$w/zones" "$w/db" "$w/run" "$w/signed"
    cp "$in/lab.example.zone" "$w/zones/lab.example.zone"
    nsec3=off
    [ "$denial" = nsec3 ] && nsec3=on
    cat > "$w/knot.conf" <<EOF
server:
    rundir: "$w/run"
database:
    storage: "$w/db"
policy:
  - id: lab
    algorithm: $name
    nsec3: $nsec3
    cds-cdnskey-publish: none
template:
  - id: default
    storage: "$w/zones"
    file: "%s.zone"
zone:
  - domain: lab.example.
    dnssec-signing: on
    dnssec-policy: lab
EOF
    run "$case kzonesign" kzonesign -c "$w/knot.conf" -t "$now" -o "$w/signed" lab.example.
    cp "$w/signed/lab.example.zone" "$out/$case.zone" || failed=1
    keymgr -c "$w/knot.conf" lab.example. ds sha256 > "$out/$case.ds" 2>&1 || failed=1
    run "$case keymgr-ds" cat "$out/$case.ds"
    keymgr -c "$w/knot.conf" lab.example. list > "$out/$case.keys" 2>&1 || failed=1
    run "$case keymgr-list" cat "$out/$case.keys"
    run "$case kzonecheck" kzonecheck -d on -o lab.example. -t "$now" -v "$out/$case.zone"
    printf '%s\t%s\t%s\t%s\t%s\n' "$case" "$alg" "$name" "$denial" "$now" >> "$out/cases.tsv"
  done
done
echo "=== end"
exit "$failed"
