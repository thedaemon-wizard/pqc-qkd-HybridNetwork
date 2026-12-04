"""dnspython checks the zones the DNSSEC lab makes (CI job dnssec, checklist row 4.4j.5).

The directory is the dnssec/ that services/webui-frontend/src/lib/dnssec/dnssecExport.test.ts writes with
DNSSEC_EXPORT_DIR set: for each of the four algorithms (8, 13, 15 and 18), the zone lab.example. signed and the DS
of its KSK, and the zone or the DS broken in each of the seven ways /dnssec breaks them, with cases.tsv saying the
step /dnssec's validator refused each at (or "secure"), the validator's time and the octets of its four responses.

For each case, with dnspython's own code (dns.zone to read the zone file, dns.dnssec.make_ds, key_id and
validate_rrsig, dns.name's canonical order, dns.message to build the responses), as /dnssec's validator reads it:

  - "The DS matches a DNSKEY": a DNSKEY with the DS's key tag and algorithm and the Zone Key flag whose SHA-256 DS
    (make_ds) is the DS (RFC 4035 section 5.2);
  - "The DNSKEY RRset's RRSIG": validate_rrsig with that key alone (section 5.3);
  - "The A RRset's RRSIG": www.lab.example. A with the zone's DNSKEY RRset;
  - "NSEC: no such name" and "NSEC: no wildcard": an NSEC covering missing.lab.example. and one covering the wildcard
    at its closest encloser, each with an RRSIG that validates (section 5.4);
  - "NSEC: no MX at www": the NSEC at www.lab.example. lists neither MX nor CNAME, and validates.

The first step that fails must be the one /dnssec names, and a good zone must pass every step. Then, as a zone
checker would: every RRset but the RRSIGs must have an RRSIG that validates, except in a zone a break changed
(exactly the A RRset of www.lab.example. for a changed, re-dated or mislabelled RRSIG), and the NSEC chain must
run through every name back to the apex (not where the NSEC that proves missing.lab.example. does not exist was
left out). Last, the four responses /dnssec computed are built with dns.message and must be as many octets as
/dnssec says. No query is sent: the socket module is disabled before anything is read.

    python -I tools/dnssec/dnspython_agrees.py <DNSSEC_EXPORT_DIR>/dnssec

Exits 1 on any disagreement, or when there is nothing to check.
"""

import socket
import sys
from pathlib import Path


def _no_network(*_args, **_kwargs):
    raise RuntimeError("this checker reads files only; it opens no socket and sends no query")


# Before dnspython is imported, so that nothing it does can reach a network.
socket.socket = _no_network  # type: ignore[assignment,misc]
socket.create_connection = _no_network  # type: ignore[assignment]
socket.getaddrinfo = _no_network  # type: ignore[assignment]

import dns.dnssec  # noqa: E402
import dns.flags  # noqa: E402
import dns.message  # noqa: E402
import dns.name  # noqa: E402
import dns.rcode  # noqa: E402
import dns.rdataclass  # noqa: E402
import dns.rdatatype  # noqa: E402
import dns.rdtypes.ANY.RRSIG  # noqa: E402
import dns.rrset  # noqa: E402
import dns.version  # noqa: E402
import dns.zone  # noqa: E402
from dns.rdtypes.ANY.NSEC import NSEC  # noqa: E402

ORIGIN = dns.name.from_text("lab.example.")
WWW = dns.name.from_text("www.lab.example.")
MISSING = dns.name.from_text("missing.lab.example.")
IN = dns.rdataclass.IN
T = dns.rdatatype
ZONE_KEY = 0x0100
STEPS = ["The DS matches a DNSKEY", "The DNSKEY RRset's RRSIG", "The A RRset's RRSIG", "NSEC: no such name",
         "NSEC: no wildcard", "NSEC: no MX at www"]
# The breaks that change one RRSIG of the zone, which a zone check must find, and the one that leaves out an NSEC.
ONE_RRSIG = {"rrsig-byte", "expired", "not-yet-valid", "key-tag"}
# Why dnspython refuses each break, at the step /dnssec names.
REASONS = {
    "rrsig-byte": "verify failure",
    "expired": "expired",
    "not-yet-valid": "not yet valid",
    "key-tag": "verify failure (no DNSKEY has its key tag and algorithm)",
    "ds-digest": "a DNSKEY has the DS's key tag and algorithm, but not its digest",
    "ds-algorithm": "no DNSKEY has the DS's key tag and algorithm",
    "nsec-missing": "no NSEC covers missing.lab.example.",
}

problems = 0


def fail(label: str, what: str) -> None:
    global problems
    problems += 1
    print(f"FAIL {label}: {what}")


def rrsigs_of(zone: dns.zone.Zone, name: dns.name.Name, covers: int):
    rdataset = zone.get_rdataset(name, T.RRSIG, covers)
    return list(rdataset) if rdataset else []


def holds(zone, name, rdtype, keys, now) -> str | None:
    """None if an RRSIG over the RRset validates with `keys`, else why not (dnspython's message for each RRSIG)."""
    rdataset = zone.get_rdataset(name, rdtype)
    if rdataset is None:
        return "no such RRset"
    why = []
    for sig in rrsigs_of(zone, name, rdtype):
        try:
            dns.dnssec.validate_rrsig((name, rdataset), sig, keys, None, now)
            return None
        except dns.dnssec.ValidationFailure as e:
            # validate_rrsig says "verify failure" both when the signature does not verify and when no key has the
            # RRSIG's key tag and algorithm: which of the two is told apart here.
            known = any(k.algorithm == sig.algorithm and dns.dnssec.key_id(k) == sig.key_tag for k in keys[sig.signer])
            why.append(str(e) + ("" if known else " (no DNSKEY has its key tag and algorithm)"))
    return "; ".join(why) or "no RRSIG"


def covers(nsec_owner: dns.name.Name, nsec: NSEC, name: dns.name.Name) -> bool:
    """RFC 4034 section 4.1.1, in dns.name's canonical order: the owner sorts before the name, the next name after it."""
    if not nsec_owner < name:
        return False
    if nsec.next <= nsec_owner:  # the last NSEC of the chain, whose next name is the apex
        return name.is_subdomain(ORIGIN)
    return name < nsec.next


def nsecs(zone):
    return [(name, rd) for name, rdataset in zone.iterate_rdatasets(T.NSEC) for rd in rdataset]


def common_ancestor(a: dns.name.Name, b: dns.name.Name) -> dns.name.Name:
    _, _, n = a.fullcompare(b)
    return dns.name.Name(a.labels[-n:]) if n else dns.name.root


def steps(zone, ds, now) -> list[tuple[str, str | None]]:
    """Each step /dnssec's validator makes, with None where it passes or why it fails; the chain stops as /dnssec's."""
    out: list[tuple[str, str | None]] = []
    dnskeys = zone.get_rdataset(ORIGIN, T.DNSKEY)
    named = [k for k in dnskeys if (k.algorithm, dns.dnssec.key_id(k)) == (ds.algorithm, ds.key_tag) and k.flags & ZONE_KEY]
    matched = [k for k in named if dns.dnssec.make_ds(ORIGIN, k, ds.digest_type) == ds]
    if not matched:
        out.append((STEPS[0], "a DNSKEY has the DS's key tag and algorithm, but not its digest" if named
                    else "no DNSKEY has the DS's key tag and algorithm"))
        return out
    out.append((STEPS[0], None))
    anchor = dns.rrset.from_rdata_list(ORIGIN, dnskeys.ttl, matched)
    why = holds(zone, ORIGIN, T.DNSKEY, {ORIGIN: anchor}, now)
    out.append((STEPS[1], why))
    if why:
        return out
    keys = {ORIGIN: dnskeys}
    out.append((STEPS[2], holds(zone, WWW, T.A, keys, now)))
    chain = nsecs(zone)
    name_proof = next(((o, n) for o, n in chain if covers(o, n, MISSING)), None)
    out.append((STEPS[3], "no NSEC covers missing.lab.example." if not name_proof
                else holds(zone, name_proof[0], T.NSEC, keys, now)))
    encloser = ORIGIN
    if name_proof:
        candidates = [common_ancestor(MISSING, name_proof[0]), common_ancestor(MISSING, name_proof[1].next)]
        encloser = max(candidates, key=lambda n: len(n.labels))
    wildcard = dns.name.from_text("*", encloser)
    wildcard_proof = next(((o, n) for o, n in chain if covers(o, n, wildcard)), None)
    out.append((STEPS[4], f"no NSEC covers {wildcard}" if not wildcard_proof
                else holds(zone, wildcard_proof[0], T.NSEC, keys, now)))
    at_www = next((n for o, n in chain if o == WWW), None)
    if at_www is None:
        out.append((STEPS[5], "no NSEC at www.lab.example."))
    else:
        listed = {t for window, bitmap in at_www.windows for i, octet in enumerate(bitmap) for bit in range(8)
                  if octet & (0x80 >> bit) for t in [window * 256 + i * 8 + bit]}
        present = [T.to_text(t) for t in (T.MX, T.CNAME) if t in listed]
        out.append((STEPS[5], f"the NSEC lists {' and '.join(present)}" if present else holds(zone, WWW, T.NSEC, keys, now)))
    return out


def zone_check(zone, now) -> tuple[list[str], bool]:
    """Every RRset that does not validate with the zone's own DNSKEY RRset, and whether the NSEC chain is whole."""
    keys = {ORIGIN: zone.get_rdataset(ORIGIN, T.DNSKEY)}
    bad = []
    for name, rdataset in zone.iterate_rdatasets():
        if rdataset.rdtype == T.RRSIG:
            continue
        if holds(zone, name, rdataset.rdtype, keys, now):
            bad.append(f"{name} {T.to_text(rdataset.rdtype)}")
    names = sorted({name for name, _ in zone.iterate_rdatasets()})
    seen, at = [], ORIGIN
    while True:
        nsec = zone.get_rdataset(at, T.NSEC)
        if nsec is None or at in seen:
            break
        seen.append(at)
        at = list(nsec)[0].next
    return bad, seen == names and at == ORIGIN


def response_sizes(zone) -> list[int]:
    """The four responses /dnssec computes, built with dns.message: as many octets as dnspython writes them."""
    def add(section, name, rdtype):
        rdataset = zone.get_rdataset(name, rdtype)
        if rdataset is not None:
            section.append(dns.rrset.from_rdata_list(name, rdataset.ttl, list(rdataset)))
        sigs = zone.get_rdataset(name, T.RRSIG, rdtype)
        if sigs is not None:
            section.append(dns.rrset.from_rdata_list(name, sigs.ttl, list(sigs)))

    def response(qname, qtype):
        q = dns.message.make_query(qname, qtype, want_dnssec=True, payload=1232)
        r = dns.message.make_response(q, our_payload=1232)
        r.flags |= dns.flags.AA
        return r

    sizes = []
    r = response(ORIGIN, T.DNSKEY)
    add(r.answer, ORIGIN, T.DNSKEY)
    sizes.append(len(r.to_wire(max_size=65535)))
    r = response(WWW, T.A)
    add(r.answer, WWW, T.A)
    sizes.append(len(r.to_wire(max_size=65535)))
    r = response(MISSING, T.A)
    r.set_rcode(dns.rcode.NXDOMAIN)
    add(r.authority, ORIGIN, T.SOA)
    chain = nsecs(zone)
    proofs = []
    name_proof = next((o for o, n in chain if covers(o, n, MISSING)), None)
    wildcard_proof = next((o for o, n in chain if covers(o, n, dns.name.from_text("*", ORIGIN))), None)
    for o in (name_proof, wildcard_proof):
        if o is not None and o not in proofs:
            proofs.append(o)
    for o in proofs:
        add(r.authority, o, T.NSEC)
    sizes.append(len(r.to_wire(max_size=65535)))
    r = response(WWW, T.MX)
    add(r.authority, ORIGIN, T.SOA)
    add(r.authority, WWW, T.NSEC)
    sizes.append(len(r.to_wire(max_size=65535)))
    return sizes


def main(directory: str) -> int:
    root = Path(directory)
    lines = (root / "cases.tsv").read_text(encoding="utf-8").splitlines()
    header, rows = lines[0].split("\t"), [dict(zip(lines[0].split("\t"), line.split("\t"))) for line in lines[1:] if line]
    assert header[:5] == ["case", "algorithm", "tamper", "page", "now"], header
    secure = refused = sizes_same = 0
    algorithms = set()
    for row in rows:
        label, tamper, page = row["case"], row["tamper"], row["page"]
        zone = dns.zone.from_file(str(root / f"{label}.zone"), origin=ORIGIN, relativize=False, check_origin=True)
        ds = next(iter(dns.zone.from_text((root / f"{label}.ds").read_text(), origin=ORIGIN, relativize=False,
                                          check_origin=False).get_rdataset(ORIGIN, T.DS)))
        now = dns.rdtypes.ANY.RRSIG.sigtime_to_posixtime(row["now"])
        algorithms.add(int(row["algorithm"]))
        result = steps(zone, ds, now)
        first = next((name for name, why in result if why), None)
        if (first or "secure") != page:
            fail(label, f"/dnssec says {page}, dnspython {first or 'secure'}: "
                        + "; ".join(f"{name}: {why}" for name, why in result if why))
        elif first and dict(result)[first] != REASONS.get(tamper):
            fail(label, f"refused at {first}, as /dnssec, but for {dict(result)[first]!r}, not {REASONS.get(tamper)!r}")
        elif first:
            refused += 1
            print(f"ok {label}: refused at {first} ({dict(result)[first]})")
        else:
            secure += 1
            print(f"ok {label}: secure")
        bad, chain = zone_check(zone, now)
        want_bad = [f"{WWW} A"] if tamper in ONE_RRSIG else []
        if bad != want_bad:
            fail(label, f"RRsets that do not validate: {bad}, expected {want_bad}")
        if chain != (tamper != "nsec-missing"):
            fail(label, f"the NSEC chain is {'whole' if chain else 'broken'}")
        mine = response_sizes(zone)
        theirs = [int(row[k]) for k in ("dnskeys", "answer", "nxdomain", "nodata")]
        if mine != theirs:
            fail(label, f"response sizes: /dnssec {theirs}, dnspython {mine}")
        else:
            sizes_same += 4
    if not rows:
        print("FAIL nothing to check")
        return 1
    print(f"{len(rows)} zones, {problems} failed")
    if problems:
        return 1
    print(f"dnspython {dns.version.version} agrees with /dnssec on {len(rows)} zones of algorithms "
          f"{', '.join(str(a) for a in sorted(algorithms))}: {secure} secure, {refused} refused at the step /dnssec names, "
          f"{sizes_same} response sizes the same")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
