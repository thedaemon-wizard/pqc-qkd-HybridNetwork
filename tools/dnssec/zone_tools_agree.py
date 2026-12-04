"""BIND, ldns and jdnssec-tools check the zones the DNSSEC lab makes (CI job dnssec, checklist row 4.4j.6).

Reads what tools/dnssec/check_zones.sh printed (each tool's exit status and output for each case) and the cases.tsv the
page's export wrote beside the zones, and holds each tool's result to what /dnssec's validator said, the break by the
break:

  - a good zone, of any of the four algorithms, every tool must accept;
  - a zone a break changed (an A RRset's RRSIG with a byte changed, expired, not yet valid or naming a key tag no
    DNSKEY has; the NSEC that proves missing.lab.example. does not exist left out) every tool must refuse, saying what
    is pinned below;
  - a DS a break changed (its digest, or the DS of a key of another algorithm) only ldns is given, as its trust anchor,
    and ldns must refuse; dnssec-verify and verifyzone check the zone alone, take no DS and must accept the unchanged
    zone, a known difference pinned with what each says.

Two more known differences are pinned with the tools' own words: ldns 1.9.2 has no algorithm 18, so check_zones.sh
does not run it on those zones; and jdnssec-tools 0.22.1's verifyzone, given the zone with the NSEC left out, stops
with a NullPointerException in ZoneVerifier.processNSEC rather than a verdict (its exit status is still not 0).

    python -I tools/dnssec/zone_tools_agree.py <output of check_zones.sh> <DNSSEC_EXPORT_DIR>/dnssec/cases.tsv

Exits 1 on any disagreement, on a tool or version other than the pinned ones, or when there is nothing to check.
"""

import sys
from pathlib import Path

VERSIONS = ["dnssec-verify 9.21.28", "verify-zone version 1.9.2 (ldns version 1.9.2)"]
MNEMONIC = {"8": "RSASHA256", "13": "ECDSAP256SHA256", "15": "ED25519", "18": "MLDSA44"}
A_RRSIG = {
    "bind": ["No correct {mnemonic} signature for www.lab.example A", "DNSSEC completeness test failed."],
    "jdnssec": ["WARNING: RRset www.lab.example./A did not verify.", "zone did not verify."],
}
# Each tool's result for each break: "accepts" or "refuses", the lines (or the start of the lines) its output must
# have, and, for a result other than the page's, why.
EXPECT: dict[str, dict[str, tuple[str, list[str], str]]] = {
    "bind": {
        "good": ("accepts", ["Zone fully signed:"], ""),
        "rrsig-byte": ("refuses", A_RRSIG["bind"], ""),
        "expired": ("refuses", ["signature has expired", *A_RRSIG["bind"]], ""),
        "not-yet-valid": ("refuses", A_RRSIG["bind"], ""),
        "key-tag": ("refuses", A_RRSIG["bind"], ""),
        "ds-digest": ("accepts", ["Zone fully signed:"], "dnssec-verify takes no DS"),
        "ds-algorithm": ("accepts", ["Zone fully signed:"], "dnssec-verify takes no DS"),
        "nsec-missing": ("refuses", ["No usable NSEC/NSEC3 chain for testing"], ""),
    },
    "ldns": {
        "good": ("accepts", ["Zone is verified and complete"], ""),
        "rrsig-byte": ("refuses", ["Error: Bogus DNSSEC signature for www.lab.example.\tA"], ""),
        "expired": ("refuses", ["Error: DNSSEC signature has expired for www.lab.example.\tA"], ""),
        "not-yet-valid": ("refuses", ["Error: DNSSEC signature not incepted yet for www.lab.example.\tA"], ""),
        "key-tag": ("refuses", ["Error: No keys with the keytag and algorithm from the RRSIG found for www.lab.example.\tA"], ""),
        "ds-digest": ("refuses", ["Error: No keys with the keytag and algorithm from the RRSIG found for lab.example.\tDNSKEY"], ""),
        "ds-algorithm": ("refuses", ["Error: No keys with the keytag and algorithm from the RRSIG found for lab.example.\tDNSKEY"], ""),
        "nsec-missing": ("refuses", ["Error: there is no NSEC(3) for lab.example."], ""),
    },
    "jdnssec": {
        "good": ("accepts", ["zone verified."], ""),
        "rrsig-byte": ("refuses", ["Reason: Signature failed to verify cryptographically with lab.example./{algorithm}/",
                                   *A_RRSIG["jdnssec"]], ""),
        "expired": ("refuses", ["Reason: Signature has expired.", *A_RRSIG["jdnssec"]], ""),
        "not-yet-valid": ("refuses", ["Reason: Signature not yet valid", *A_RRSIG["jdnssec"]], ""),
        "key-tag": ("refuses", ["Reason: Could not find matching trusted key", *A_RRSIG["jdnssec"]], ""),
        "ds-digest": ("accepts", ["zone verified."], "verifyzone takes no DS"),
        "ds-algorithm": ("accepts", ["zone verified."], "verifyzone takes no DS"),
        "nsec-missing": ("refuses", [
            'java.lang.NullPointerException: Cannot invoke "com.verisignlabs.dnssec.security.ZoneVerifier$MarkRRset.setMark(boolean)"'
            ' because "<local3>" is null',
            "\tat com.verisignlabs.dnssec.security.ZoneVerifier.processNSEC(Unknown Source)"],
            "verifyzone stops with a NullPointerException rather than a verdict"),
    },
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
    for v in VERSIONS:
        if v not in versions:
            fail(f"the image does not report {v!r}: {versions}")
    lines = Path(cases).read_text(encoding="utf-8").splitlines()
    rows = [dict(zip(lines[0].split("\t"), line.split("\t"))) for line in lines[1:] if line]
    agree = differ = skipped = 0
    for row in rows:
        case, algorithm, tamper, page = row["case"], row["algorithm"], row["tamper"], row["page"]
        page_result = "accepts" if page == "secure" else "refuses"
        if (tamper == "good") != (page == "secure"):
            fail(f"{case}: the page says {page} of a case it labels {tamper}")
        for tool in ("bind", "ldns", "jdnssec"):
            got = found.get((case, tool))
            if got is None:
                fail(f"{case} {tool}: no result")
                continue
            status, out = got
            if tool == "ldns" and algorithm == "18":
                if status != "skipped" or out != ["ldns 1.9.2 has no algorithm 18"]:
                    fail(f"{case} ldns: expected it skipped for algorithm 18, got {status} {out}")
                else:
                    skipped += 1
                continue
            result, want, why = EXPECT[tool][tamper]
            want = [w.format(mnemonic=MNEMONIC[algorithm], algorithm=algorithm) for w in want]
            actual = "accepts" if status == "0" else "refuses"
            missing = [w for w in want if not any(line.startswith(w) or w in line for line in out)]
            if actual != result or missing:
                fail(f"{case} {tool}: expected it {result}" + (f" ({why})" if why else "")
                     + f", it {actual} (exit {status})" + (f"; missing {missing}" if missing else ""))
            elif result == page_result and not why:
                agree += 1
                print(f"ok {case} {tool}: {actual}, as /dnssec does")
            else:
                differ += 1
                print(f"ok {case} {tool}: {actual}, a known difference: {why}")
    if not rows:
        print("FAIL nothing to check")
        return 1
    runs = agree + differ + skipped
    print(f"{len(rows)} zones, {runs} runs, {problems} failed")
    if problems:
        return 1
    print(f"BIND 9.21.28's dnssec-verify, ldns 1.9.2's ldns-verify-zone and jdnssec-tools 0.22.1's verifyzone on {len(rows)} "
          f"zones: {agree} results as /dnssec's, {differ} known differences as pinned, {skipped} not run (ldns has no algorithm 18)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
