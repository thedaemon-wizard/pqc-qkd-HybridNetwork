"""Knot DNS 3.6.3's kzonecheck checks the zones the DNSSEC lab makes (CI job knot-dnssec, checklist row 4.4j.11).

Reads what tools/dnssec/knot/check_zones.sh printed (kzonecheck's exit status and output for each case) and the
cases.tsv the page's export wrote beside the zones, the 84 that BIND, ldns and jdnssec-tools read (row 4.4j.6), and
holds kzonecheck's result to what /dnssec's validator said, break by break, for the zones signed with NSEC and those
signed with NSEC3 (RFC 5155) alike:

  - a good zone, of any of the four algorithms, it must accept ("No error found"): with NSEC3 too, with a salt or the
    Opt-Out flag (whose NXDOMAIN the page finds insecure, every step passing);
  - a zone a break changed it must refuse, in the words pinned below: an A RRset's RRSIG with a byte changed, expired,
    not yet valid or naming a key tag no DNSKEY has ("no valid signature for a record (record type A)"); the NSEC that
    proves missing.lab.example. does not exist left out, www.lab.example.'s NSEC3 at a hash one bit off and the
    NSEC3PARAM whose salt no NSEC3 has ("missing NSEC(3) record", at the name whose NSEC or NSEC3 is missing); a gap in
    the NSEC3 chain ("inconsistent NSEC(3) chain", at the NSEC3 whose next hashed owner name is wrong); and the chain of
    501 iterations, which it refuses as the page does, but before any DNSSEC check: it does not load a zone whose
    NSEC3PARAM has more than 256 iterations (CONF_NSEC3_MAX_ITERS, src/knot/conf/schema.h; the page's limit is RFC 9276
    section 3.1's 0, BIND's 50);
  - a DS a break changed (its digest, or the DS of a key of another algorithm) it never sees: kzonecheck checks the zone
    alone and takes no DS, so it accepts the unchanged zone, a known difference, as BIND's dnssec-verify and
    jdnssec-tools' verifyzone do.

Of the ML-DSA-44 zones whose A RRSIG had a byte changed, kzonecheck's output also has a line from the leancrypto inside
Fedora's GnuTLS 3.8.14 (its lc_dilithium_verify_internal_noahat, "Error -74", EBADMSG): the signature was checked and
did not verify. It is pinned with the refusal.

    python -I tools/dnssec/knot/kzonecheck_agrees.py <output of check_zones.sh> <DNSSEC_EXPORT_DIR>/dnssec/cases.tsv

Exits 1 on any disagreement, on a version other than the pinned one, or when there is nothing to check.
"""

import sys
from pathlib import Path

VERSION = "kzonecheck, Knot DNS 3.6.3"
A_RRSIG = ["[www.lab.example.] no valid signature for a record (record type A)", "Error summary:"]
LEANCRYPTO = "Error -74 at ../ml-dsa/src/dilithium_signature_impl.h:lc_dilithium_verify_internal_noahat:836"
NO_DS = "kzonecheck takes no DS"
# kzonecheck's result for each break: "accepts" or "refuses", the lines (or the start of the lines) its output must
# have, and, for a result other than the page's, why.
EXPECT: dict[str, tuple[str, list[str], str]] = {
    "good": ("accepts", ["No error found"], ""),
    "rrsig-byte": ("refuses", A_RRSIG, ""),
    "expired": ("refuses", A_RRSIG, ""),
    "not-yet-valid": ("refuses", A_RRSIG, ""),
    "key-tag": ("refuses", A_RRSIG, ""),
    "ds-digest": ("accepts", ["No error found"], NO_DS),
    "ds-algorithm": ("accepts", ["No error found"], NO_DS),
    "nsec-missing": ("refuses", ["[lab.example.] missing NSEC(3) record"], ""),
    "nsec3-hash": ("refuses", ["[www.lab.example.] missing NSEC(3) record"], ""),
    "nsec3-gap": ("refuses", ["[mp2n9neqchda8fj7err34ck76ufsak6r.lab.example.] inconsistent NSEC(3) chain"], ""),
    "nsec3-iterations": ("refuses", ["error: [lab.example.] failed to load NSEC3 parameters (missing or wrong NSEC3PARAM record)",
                                     "error: failed to run semantic checks"], ""),
    "nsec3param": ("refuses", ["[lab.example.] missing NSEC(3) record"], ""),
}

problems = 0


def fail(what: str) -> None:
    global problems
    problems += 1
    print(f"FAIL {what}")


def blocks(text: str) -> dict[tuple[str, str], tuple[str, list[str]]]:
    """Each "=== <case> <tool> <status>" block: its status and its output lines, the "| " taken off."""
    out: dict[tuple[str, str], tuple[str, list[str]]] = {}
    key = None
    for line in text.splitlines():
        if line.startswith("=== "):
            parts = line[4:].split(" ")
            key = (parts[0], parts[1]) if len(parts) == 3 else (parts[0], "")
            out[key] = (parts[2] if len(parts) == 3 else "", [])
        elif line.startswith("| ") or line == "|":
            if key is not None:
                out[key][1].append(line[2:])
    return out


def main(output: str, cases: str) -> int:
    found = blocks(Path(output).read_text(encoding="utf-8"))
    versions = found.get(("versions", ""), ("", []))[1]
    if VERSION not in versions:
        fail(f"the image does not report {VERSION!r}: {versions}")
    lines = Path(cases).read_text(encoding="utf-8").splitlines()
    rows = [dict(zip(lines[0].split("\t"), line.split("\t"))) for line in lines[1:] if line]
    agree = differ = 0
    for row in rows:
        case, algorithm, tamper, page = row["case"], row["algorithm"], row["tamper"], row["page"]
        page_result = "accepts" if page == "secure" else "refuses"
        if (tamper == "good") != (page == "secure"):
            fail(f"{case}: the page says {page} of a case it labels {tamper}")
        got = found.get((case, "knot"))
        if got is None:
            fail(f"{case} knot: no result")
            continue
        status, out = got
        result, want, why = EXPECT[tamper]
        if algorithm == "18" and tamper == "rrsig-byte":
            want = [*want, LEANCRYPTO]
        actual = "accepts" if status == "0" else "refuses"
        missing = [w for w in want if not any(line.startswith(w) or w in line for line in out)]
        if actual != result or missing:
            fail(f"{case} knot: expected it {result}" + (f" ({why})" if why else "")
                 + f", it {actual} (exit {status})" + (f"; missing {missing}" if missing else ""))
        elif result == page_result and not why:
            agree += 1
            print(f"ok {case} knot: {actual}, as /dnssec does")
        else:
            differ += 1
            print(f"ok {case} knot: {actual}, a known difference: {why}")
    if not rows:
        print("FAIL nothing to check")
        return 1
    print(f"{len(rows)} zones, {agree + differ} runs, {problems} failed")
    if problems:
        return 1
    algorithms = ", ".join(sorted({row["algorithm"] for row in rows}, key=int))
    nsec3 = sum(1 for row in rows if row.get("denial") == "nsec3")
    print(f"Knot DNS 3.6.3's kzonecheck agrees with /dnssec on {len(rows)} zones of algorithms {algorithms}, {nsec3} of them with "
          f"NSEC3: {agree} results as /dnssec's, {differ} known differences as pinned ({NO_DS})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
