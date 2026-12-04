"""dnspython checks the zones the DNSSEC lab makes (CI job dnssec, checklist row 4.4j.5).

The directory is the dnssec/ that services/webui-frontend/src/lib/dnssec/dnssecExport.test.ts writes with
DNSSEC_EXPORT_DIR set: for each of the four algorithms (8, 13, 15 and 18), the zone lab.example. signed and the DS
of its KSK, with NSEC and with NSEC3 (RFC 5155), and the zone or the DS broken in each of the ways /dnssec breaks them,
with cases.tsv saying the step /dnssec's validator refused each at (or "secure"), the validator's time, the octets of
its four responses, the denial of existence and the four verdicts.

For each case, with dnspython's own code (dns.zone to read the zone file, dns.dnssec.make_ds, key_id and
validate_rrsig, dns.name's canonical order, dns.message to build the responses), as /dnssec's validator reads it:

  - "The DS matches a DNSKEY": a DNSKEY with the DS's key tag and algorithm and the Zone Key flag whose SHA-256 DS
    (make_ds) is the DS (RFC 4035 section 5.2);
  - "The DNSKEY RRset's RRSIG": validate_rrsig with that key alone (section 5.3);
  - "The A RRset's RRSIG": www.lab.example. A with the zone's DNSKEY RRset;
  - "NSEC: no such name" and "NSEC: no wildcard": an NSEC covering missing.lab.example. and one covering the wildcard
    at its closest encloser, each with an RRSIG that validates (section 5.4);
  - "NSEC: no MX at www": the NSEC at www.lab.example. lists neither MX nor CNAME, and validates.

In a zone signed with NSEC3 the last four are RFC 5155 section 8's, on the NSEC3 records a server sends from the chain
the NSEC3PARAM names (sections 4 and 7.2), each name hashed with dns.dnssec.nsec3_hash and each NSEC3 used only once its
RRSIG validates, with hash algorithm 1, flags 0 or 1 and no more than 0 iterations (RFC 9276, as the page's validator):

  - "NSEC3: closest encloser": an NSEC3 matching the longest ancestor of missing.lab.example. (section 8.3), from this
    zone (no DNAME, no NS without SOA);
  - "NSEC3: no such name" and "NSEC3: no wildcard": NSEC3 records covering the next closer name and the wildcard at
    the closest encloser (sections 8.3 and 8.4); where the first has the Opt-Out flag, the NXDOMAIN is insecure
    (section 9.2);
  - "NSEC3: no MX at www": the NSEC3 matching www.lab.example. lists neither MX nor CNAME (section 8.5).

The first step that fails must be the one /dnssec names, and a good zone must pass every step; the four verdicts must
be the page's. Then, as a zone checker would: every RRset but the RRSIGs must have an RRSIG that validates, except in a
zone a break changed (exactly the A RRset of www.lab.example. for a changed, re-dated or mislabelled RRSIG); the NSEC
chain must run through every name back to the apex (not where the NSEC that proves missing.lab.example. does not exist
was left out); and an NSEC3 chain must have an NSEC3 of the NSEC3PARAM's parameters at the hash of every name and none
elsewhere, each next hashed owner name the following hash, with 0 iterations (not where a break of NSEC3 changed it).
Last, the four responses /dnssec computed are built with dns.message and must be as many octets as /dnssec says. No
query is sent: the socket module is disabled before anything is read.

    python -I tools/dnssec/dnspython_agrees.py <DNSSEC_EXPORT_DIR>/dnssec

Exits 1 on any disagreement, or when there is nothing to check.
"""

import base64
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
from dns.rdtypes.ANY.NSEC3 import NSEC3  # noqa: E402

ORIGIN = dns.name.from_text("lab.example.")
WWW = dns.name.from_text("www.lab.example.")
MISSING = dns.name.from_text("missing.lab.example.")
IN = dns.rdataclass.IN
T = dns.rdatatype
ZONE_KEY = 0x0100
STEPS = ["The DS matches a DNSKEY", "The DNSKEY RRset's RRSIG", "The A RRset's RRSIG", "NSEC: no such name",
         "NSEC: no wildcard", "NSEC: no MX at www"]
STEPS_NSEC3 = [*STEPS[:3], "NSEC3: closest encloser", "NSEC3: no such name", "NSEC3: no wildcard", "NSEC3: no MX at www"]
# RFC 9276 section 3.1: a zone MUST use 0 iterations; the page's validator refuses more, after the RRSIG validates.
ITERATIONS_LIMIT = 0
OPT_OUT = 0x01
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
    "nsec3-hash": "no NSEC3 matches www.lab.example.",
    "nsec3-gap": "no NSEC3 covers missing.lab.example.",
    "nsec3-iterations": "the NSEC3 records have 501 iterations, more than 0 (RFC 9276)",
    "nsec3param": "no NSEC3 came back: none has the NSEC3PARAM's parameters",
}
# The breaks after which a zone checker finds the NSEC or NSEC3 chain not whole.
CHAIN_BROKEN = {"nsec-missing", "nsec3-hash", "nsec3-gap", "nsec3-iterations", "nsec3param"}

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


def steps(zone, ds, now, denial: str = "nsec") -> tuple[list[tuple[str, str | None]], bool]:
    """Each step /dnssec's validator makes, with None where it passes or why it fails; the chain stops as /dnssec's.
    And whether an Opt-Out NSEC3 leaves the NXDOMAIN insecure."""
    out: list[tuple[str, str | None]] = []
    dnskeys = zone.get_rdataset(ORIGIN, T.DNSKEY)
    named = [k for k in dnskeys if (k.algorithm, dns.dnssec.key_id(k)) == (ds.algorithm, ds.key_tag) and k.flags & ZONE_KEY]
    matched = [k for k in named if dns.dnssec.make_ds(ORIGIN, k, ds.digest_type) == ds]
    if not matched:
        out.append((STEPS[0], "a DNSKEY has the DS's key tag and algorithm, but not its digest" if named
                    else "no DNSKEY has the DS's key tag and algorithm"))
        return out, False
    out.append((STEPS[0], None))
    anchor = dns.rrset.from_rdata_list(ORIGIN, dnskeys.ttl, matched)
    why = holds(zone, ORIGIN, T.DNSKEY, {ORIGIN: anchor}, now)
    out.append((STEPS[1], why))
    if why:
        return out, False
    keys = {ORIGIN: dnskeys}
    out.append((STEPS[2], holds(zone, WWW, T.A, keys, now)))
    if denial == "nsec3":
        denied, opt_out = nsec3_steps(zone, keys, now)
        return out + denied, opt_out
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
    return out, False


def verdicts_of(result: list[tuple[str, str | None]], opt_out: bool) -> str:
    """The four verdicts, as /dnssec's validator gives them: the keys, the answer, the NXDOMAIN and the no-data answer."""
    passed = {name for name, why in result if why is None}
    if len(passed & set(STEPS[:2])) < 2:
        return "bogus bogus bogus bogus"
    nx = [n for n in (*STEPS[3:5], *STEPS_NSEC3[3:6]) if any(n == name for name, _ in result)]
    nodata = [n for n in (STEPS[5], STEPS_NSEC3[6]) if any(n == name for name, _ in result)]
    nxdomain = ("insecure" if opt_out else "secure") if all(n in passed for n in nx) else "bogus"
    return " ".join(["secure", "secure" if STEPS[2] in passed else "bogus", nxdomain,
                     "secure" if all(n in passed for n in nodata) else "bogus"])


# -- NSEC3 (RFC 5155) --------------------------------------------------------------------------------------------


def b32(raw: bytes) -> str:
    """base32hex, unpadded, in upper case, as dns.dnssec.nsec3_hash writes a hash."""
    return base64.b32hexencode(raw).decode().rstrip("=")


def hash3(name: dns.name.Name, params) -> str:
    """The hash of a name with an NSEC3's (or the NSEC3PARAM's) algorithm, salt and iterations: dnspython's own."""
    return dns.dnssec.nsec3_hash(name, params.salt, params.iterations, params.algorithm)


def owner_hash(owner: dns.name.Name) -> str | None:
    """The hash an NSEC3's owner name carries, one label above the zone's name; None for any other name."""
    return owner.labels[0].decode().upper() if owner.parent() == ORIGIN else None


def matches3(owner: dns.name.Name, nsec3: NSEC3, name: dns.name.Name) -> bool:
    return owner_hash(owner) == hash3(name, nsec3)


def covers3(owner: dns.name.Name, nsec3: NSEC3, name: dns.name.Name) -> bool:
    """RFC 5155 section 1.3: the name's hash after the owner's and before the next, wrapping at the chain's end."""
    own, nxt, h = owner_hash(owner), b32(nsec3.next), hash3(name, nsec3)
    if own is None:
        return False
    return own < h < nxt if nxt > own else (h > own or h < nxt)


def nsec3param(zone):
    """The NSEC3PARAM at the apex with a Flags field of 0, the one a server goes by (RFC 5155 sections 4 and 7.3)."""
    rdataset = zone.get_rdataset(ORIGIN, T.NSEC3PARAM)
    return next((rd for rd in rdataset if rd.flags == 0), None) if rdataset else None


def served_chain(zone, param) -> list[tuple[dns.name.Name, NSEC3]]:
    """The NSEC3 records whose hash algorithm, iterations and salt are the NSEC3PARAM's: the chain a server serves."""
    if param is None or param.algorithm != 1:
        return []
    return [(o, rd) for o, rdataset in zone.iterate_rdatasets(T.NSEC3) for rd in rdataset
            if (rd.algorithm, rd.iterations, rd.salt) == (param.algorithm, param.iterations, param.salt)]


def names_of(zone) -> set[dns.name.Name]:
    """The zone's names: each owner but an NSEC3's, and each empty non-terminal above one."""
    out = set()
    for name, rdataset in zone.iterate_rdatasets():
        if rdataset.rdtype == T.NSEC3 or (rdataset.rdtype == T.RRSIG and rdataset.covers == T.NSEC3):
            continue
        while True:
            out.add(name)
            if name == ORIGIN:
                break
            name = name.parent()
    return out


def respond3(zone, qname: dns.name.Name) -> list[tuple[dns.name.Name, NSEC3]]:
    """The NSEC3 records /dnssec's server sends for qname, in its order (validate.ts, respond3): for a name the zone has,
    the one matching it or else the one covering it; for one it does not, those matching the closest encloser and
    covering the next closer name and the wildcard at the closest encloser (RFC 5155 sections 7.2.1 to 7.2.3)."""
    param = nsec3param(zone)
    chain = served_chain(zone, param)

    def match(name):
        return next(((o, rd) for o, rd in chain if owner_hash(o) == hash3(name, param)), None)

    def cover(name):
        return next(((o, rd) for o, rd in chain if covers3(o, rd, name)), None)

    names = names_of(zone)
    if qname in names:
        proofs = [match(qname) or cover(qname)]
    else:
        encloser = qname.parent()
        while encloser not in names and encloser != ORIGIN:
            encloser = encloser.parent()
        next_closer = dns.name.Name(qname.labels[-(len(encloser.labels) + 1):])
        proofs = [match(encloser), cover(next_closer), cover(dns.name.from_text("*", encloser))]
    out: list[tuple[dns.name.Name, NSEC3]] = []
    for p in proofs:
        if p is not None and p[0] not in [o for o, _ in out]:
            out.append(p)
    return out


def types_of(nsec) -> set[int]:
    """The types an NSEC or NSEC3 record's type bit maps list."""
    return {window * 256 + i * 8 + bit for window, bitmap in nsec.windows for i, octet in enumerate(bitmap) for bit in range(8)
            if octet & (0x80 >> bit)}


def nsec3_steps(zone, keys, now) -> tuple[list[tuple[str, str | None]], bool]:
    """The NSEC3 steps of RFC 5155 section 8 on what the server sends, as /dnssec's validator makes them, and whether the
    NSEC3 covering the next closer name has the Opt-Out flag (the NXDOMAIN then insecure, section 9.2)."""
    def read(sent):
        usable, refused = [], []
        for owner, rd in sent:
            if rd.algorithm != 1 or rd.flags & ~OPT_OUT:
                refused.append(f"an NSEC3 with hash algorithm {rd.algorithm} and flags {rd.flags}, which RFC 5155 section 8 ignores")
                continue
            why = holds(zone, owner, T.NSEC3, keys, now)
            if why is None and rd.iterations > ITERATIONS_LIMIT:
                why = f"the NSEC3 records have {rd.iterations} iterations, more than {ITERATIONS_LIMIT} (RFC 9276)"
            (refused if why else usable).append(why or (owner, rd))
        return usable, refused

    def unproved(sent, refused, what):
        if not sent:
            return "no NSEC3 came back: none has the NSEC3PARAM's parameters"
        return refused[0] if refused and len(refused) == len(sent) else what

    out: list[tuple[str, str | None]] = []
    sent = respond3(zone, MISSING)
    usable, refused = read(sent)
    encloser, sname = None, MISSING
    while True:
        if any(matches3(o, rd, sname) for o, rd in usable):
            encloser = sname
            break
        if sname == ORIGIN:
            break
        sname = sname.parent()
    if encloser is None:
        why = unproved(sent, refused, f"no NSEC3 matches an encloser of {MISSING}")
    elif encloser == MISSING:
        why = f"an NSEC3 matches {MISSING} itself"
    else:
        listed = types_of(next(rd for o, rd in usable if matches3(o, rd, encloser)))
        why = "the encloser's NSEC3 is not this zone's" if T.DNAME in listed or (T.NS in listed and T.SOA not in listed) else None
    out.append((STEPS_NSEC3[3], why))
    closest = encloser if encloser not in (None, MISSING) else ORIGIN
    next_closer = dns.name.Name(MISSING.labels[-(len(closest.labels) + 1):])
    cover = next(((o, rd) for o, rd in usable if covers3(o, rd, next_closer)), None)
    out.append((STEPS_NSEC3[4], None if cover else unproved(sent, refused, f"no NSEC3 covers {next_closer}")))
    wildcard = dns.name.from_text("*", closest)
    out.append((STEPS_NSEC3[5], None if any(covers3(o, rd, wildcard) for o, rd in usable)
                else unproved(sent, refused, f"no NSEC3 covers {wildcard}")))
    opt_out = bool(cover and cover[1].flags & OPT_OUT)
    sent = respond3(zone, WWW)
    usable, refused = read(sent)
    at = next((rd for o, rd in usable if matches3(o, rd, WWW)), None)
    if at is None:
        out.append((STEPS_NSEC3[6], unproved(sent, refused, f"no NSEC3 matches {WWW}")))
    else:
        present = [T.to_text(t) for t in (T.MX, T.CNAME) if t in types_of(at)]
        out.append((STEPS_NSEC3[6], f"the NSEC3 lists {' and '.join(present)}" if present else None))
    return out, opt_out


def nsec3_chain_whole(zone) -> bool:
    """An NSEC3 of the NSEC3PARAM's parameters at the hash of every name and none elsewhere, each next hashed owner name
    the following hash (RFC 5155 sections 4 and 7.1), with no more than 0 iterations (RFC 9276 section 3.1)."""
    param = nsec3param(zone)
    if param is None or param.iterations > ITERATIONS_LIMIT:
        return False
    chain = served_chain(zone, param)
    every = [o for o, rdataset in zone.iterate_rdatasets(T.NSEC3) for _ in rdataset]
    want = sorted(hash3(n, param) for n in names_of(zone))
    if sorted(owner_hash(o) for o, _ in chain) != want or len(every) != len(chain):
        return False
    by_hash = {owner_hash(o): rd for o, rd in chain}
    return all(b32(by_hash[h].next) == want[(i + 1) % len(want)] for i, h in enumerate(want))


def zone_check(zone, now, denial: str = "nsec") -> tuple[list[str], bool]:
    """Every RRset that does not validate with the zone's own DNSKEY RRset, and whether its NSEC or NSEC3 chain is whole."""
    keys = {ORIGIN: zone.get_rdataset(ORIGIN, T.DNSKEY)}
    bad = []
    for name, rdataset in zone.iterate_rdatasets():
        if rdataset.rdtype == T.RRSIG:
            continue
        if holds(zone, name, rdataset.rdtype, keys, now):
            bad.append(f"{name} {T.to_text(rdataset.rdtype)}")
    if denial == "nsec3":
        return bad, nsec3_chain_whole(zone)
    names = sorted({name for name, _ in zone.iterate_rdatasets()})
    seen, at = [], ORIGIN
    while True:
        nsec = zone.get_rdataset(at, T.NSEC)
        if nsec is None or at in seen:
            break
        seen.append(at)
        at = list(nsec)[0].next
    return bad, seen == names and at == ORIGIN


def response_sizes(zone, denial: str = "nsec") -> list[int]:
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
    if denial == "nsec3":
        for o, _ in respond3(zone, MISSING):
            add(r.authority, o, T.NSEC3)
        sizes.append(len(r.to_wire(max_size=65535)))
        r = response(WWW, T.MX)
        add(r.authority, ORIGIN, T.SOA)
        for o, _ in respond3(zone, WWW):
            add(r.authority, o, T.NSEC3)
        sizes.append(len(r.to_wire(max_size=65535)))
        return sizes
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
    passed = insecure = refused = sizes_same = 0
    algorithms = set()
    for row in rows:
        label, tamper, page = row["case"], row["tamper"], row["page"]
        denial = row.get("denial", "nsec")
        zone = dns.zone.from_file(str(root / f"{label}.zone"), origin=ORIGIN, relativize=False, check_origin=True)
        ds = next(iter(dns.zone.from_text((root / f"{label}.ds").read_text(), origin=ORIGIN, relativize=False,
                                          check_origin=False).get_rdataset(ORIGIN, T.DS)))
        now = dns.rdtypes.ANY.RRSIG.sigtime_to_posixtime(row["now"])
        algorithms.add(int(row["algorithm"]))
        result, opt_out = steps(zone, ds, now, denial)
        first = next((name for name, why in result if why), None)
        verdicts = verdicts_of(result, opt_out)
        if (first or "secure") != page:
            fail(label, f"/dnssec says {page}, dnspython {first or 'secure'}: "
                        + "; ".join(f"{name}: {why}" for name, why in result if why))
        elif first and dict(result)[first] != REASONS.get(tamper):
            fail(label, f"refused at {first}, as /dnssec, but for {dict(result)[first]!r}, not {REASONS.get(tamper)!r}")
        elif "verdicts" in row and verdicts != row["verdicts"]:
            fail(label, f"verdicts: /dnssec {row['verdicts']}, dnspython {verdicts}")
        elif first:
            refused += 1
            print(f"ok {label}: refused at {first} ({dict(result)[first]})")
        else:
            passed += 1
            insecure += "insecure" in verdicts
            print(f"ok {label}: every step passes ({verdicts})")
        bad, chain = zone_check(zone, now, denial)
        want_bad = [f"{WWW} A"] if tamper in ONE_RRSIG else []
        if bad != want_bad:
            fail(label, f"RRsets that do not validate: {bad}, expected {want_bad}")
        if chain != (tamper not in CHAIN_BROKEN):
            fail(label, f"the {denial.upper()} chain is {'whole' if chain else 'broken'}")
        mine = response_sizes(zone, denial)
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
    nsec3 = sum(1 for row in rows if row.get("denial") == "nsec3")
    print(f"dnspython {dns.version.version} agrees with /dnssec on {len(rows)} zones of algorithms "
          f"{', '.join(str(a) for a in sorted(algorithms))}, {nsec3} of them with NSEC3: {passed} pass every step "
          f"({insecure} with the NXDOMAIN insecure), {refused} refused at the step /dnssec names, {sizes_same} response sizes the same")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
