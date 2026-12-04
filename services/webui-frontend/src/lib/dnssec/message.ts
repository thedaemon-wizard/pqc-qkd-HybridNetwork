/**
 * A DNS response in wire format (RFC 1035 section 4), only to count its octets: the DNSSEC lab says how large an
 * answer with its RRSIGs is, as computed from the records, and compares it with the UDP payload DNS Flag Day 2020
 * proposed (1232 octets, RFC 9715 Appendix A), which BIND 9, Knot and Unbound use by default (RFC 9715 Appendix C).
 * Nothing is sent: the lab has no server and makes no query.
 *
 * The response is the minimal one an authoritative server gives a query with the DO bit (RFC 3225): the answer and its
 * RRSIGs, or the SOA and the NSEC records that prove the denial with theirs, and an OPT record of no options (RFC 6891,
 * 11 octets); no NS RRset or glue beside them. Names are compressed as RFC 1035 section 4.1.4 allows: owner names, and
 * the names inside NS, SOA and MX RDATA. The signer's name of an RRSIG and the next name of an NSEC are not, as RFC 4034
 * sections 3.1.7 and 4.1.1 say a sender MUST NOT compress them.
 */
import { CLASS_IN, concat, labels, rdataWire, TYPE, u16, u32, type Rdata, type Rr, type TypeName } from "./wire";

export interface Response {
  qname: string;
  qtype: TypeName;
  rcode: "NOERROR" | "NXDOMAIN";
  answer: Rr[];
  authority: Rr[];
}

/** DNS Flag Day 2020's UDP payload, the default of BIND 9, Knot and Unbound (RFC 9715 Appendices A and C). */
export const EDNS_PAYLOAD = 1232;
/** RFC 9715's recommended maximum DNS/UDP payload (its recommendations R3 and R5). */
export const RFC9715_MAXIMUM = 1400;
const OPT = 41;
const RCODE = { NOERROR: 0, NXDOMAIN: 3 } as const;
/** The OPT record's flags: the DO bit (RFC 3225), in the high bit of its TTL's low 16 bits. */
const DO_BIT = 0x8000;

class Writer {
  private parts: Uint8Array[] = [];
  private length = 0;
  /** Where each name already written starts, by its lower-case presentation form. */
  private names = new Map<string, number>();

  put(b: Uint8Array) {
    this.parts.push(b);
    this.length += b.length;
  }

  /** A name, compressed against the names written before it when `compress` (RFC 1035 section 4.1.4). */
  name(name: string, compress: boolean) {
    const ls = labels(name);
    for (let i = 0; i < ls.length; i++) {
      const suffix = `${ls.slice(i).join(".")}.`;
      const at = this.names.get(suffix);
      if (compress && at !== undefined) {
        this.put(u16(0xc000 | at));
        return;
      }
      if (this.length <= 0x3fff) this.names.set(suffix, this.length);
      this.put(concat(Uint8Array.of(ls[i].length), new TextEncoder().encode(ls[i])));
    }
    this.put(Uint8Array.of(0));
  }

  rdata(r: Rdata): Uint8Array {
    // The RDATA of the types RFC 1035 defines may compress its names; the others are written as they are.
    const inner = new Writer();
    inner.length = this.length + 10;
    inner.names = this.names;
    switch (r.type) {
      case "NS": inner.name(r.host, true); break;
      case "MX": inner.put(u16(r.preference)); inner.name(r.exchange, true); break;
      case "SOA":
        inner.name(r.mname, true);
        inner.name(r.rname, true);
        inner.put(concat(u32(r.serial), u32(r.refresh), u32(r.retry), u32(r.expire), u32(r.minimum)));
        break;
      default: inner.put(rdataWire(r));
    }
    return inner.bytes();
  }

  rr(rr: Rr) {
    this.name(rr.owner, true);
    const rdata = this.rdata(rr.rdata);
    this.put(concat(u16(TYPE[rr.rdata.type]), u16(CLASS_IN), u32(rr.ttl), u16(rdata.length), rdata));
  }

  bytes(): Uint8Array {
    return concat(...this.parts);
  }
}

/** The response's octets: header, question, answer, authority and the OPT record, as a server would send them over UDP. */
export function responseWire(r: Response, payload = EDNS_PAYLOAD): Uint8Array {
  const w = new Writer();
  // ID 0; QR and AA set; RCODE; one question, the answer and authority counts, one additional (the OPT).
  w.put(concat(u16(0), u16(0x8400 | RCODE[r.rcode]), u16(1), u16(r.answer.length), u16(r.authority.length), u16(1)));
  w.name(r.qname, false);
  w.put(concat(u16(TYPE[r.qtype]), u16(CLASS_IN)));
  for (const rr of [...r.answer, ...r.authority]) w.rr(rr);
  w.put(concat(Uint8Array.of(0), u16(OPT), u16(payload), u32(DO_BIT), u16(0)));
  return w.bytes();
}

export const responseSize = (r: Response) => responseWire(r).length;
