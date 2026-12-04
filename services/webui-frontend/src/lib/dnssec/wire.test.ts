/**
 * The DNSSEC lab's wire forms (checklist row 4.4j.2): names in canonical form and order (RFC 4034 section 6.1), the
 * Labels count (section 3.1.3), NSEC type bit maps (section 4.1.2), the canonical order of an RRset's records and the
 * data an RRSIG signs (sections 6.3 and 3.1.8, a wildcard's owner included), the key tag's carry (Appendix B and its
 * erratum 4552), the presentation format, and a response's octets with name compression (RFC 1035 section 4.1.4), the
 * signer's and next names left uncompressed (RFC 4034 sections 3.1.7 and 4.1.1). And NSEC3's (RFC 5155): base32hex
 * (RFC 4648 section 7), held to JavaScript's own radix-32 digits, which are its alphabet; the hash of section 5, held to
 * a second SHA-1, node's OpenSSL; and the NSEC3 and NSEC3PARAM RDATA of sections 3.2 and 4.2 with their presentation
 * format, RFC 9276's recommended parameters written as its section 3.1 writes them. The examples of the four algorithms'
 * documents are row 4.4j.1 (knownAnswers.test.ts).
 */
import { describe, expect, it } from "vitest";
import { createHash, randomBytes } from "node:crypto";
import { EDNS_PAYLOAD, responseSize, responseWire, type Response } from "./message";
import {
  canonicalRrset, compareNames, concat, fromBase32Hex, fromBase64, hashedOwner, hashOfOwner, ipv4Text, ipv6Text, keyTag, labelCount, labels,
  nameWire, nsec3Hash, parentOf, presentRdata, presentRr, rdataWire, readRrsigTime, readSalt, readTypeBitmaps, rrsigTime, saltText,
  signedData, toBase32Hex, toBase64, toHex, typeBitmaps, TYPE, u16, type Nsec3Rdata, type Rr, type RrsigRdata,
} from "./wire";

describe("names", () => {
  it("are read as absolute names of the labels the lab writes, in lower case", () => {
    expect(labels("WWW.Lab.Example.")).toEqual(["www", "lab", "example"]);
    expect(labels(".")).toEqual([]);
    expect(() => labels("www.lab.example")).toThrow("not an absolute name");
    expect(() => labels("a..example.")).toThrow();
    expect(() => labels("a.*.example.")).toThrow();
    expect(() => labels(`${"a".repeat(64)}.example.`)).toThrow();
  });

  it("are written in canonical wire format: labels in lower case, uncompressed, then the root", () => {
    expect([...nameWire("Lab.Example.")]).toEqual([3, 0x6c, 0x61, 0x62, 7, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0]);
    expect([...nameWire(".")]).toEqual([0]);
  });

  it("count their labels as the RRSIG's Labels field does: not the root, not a leading *", () => {
    expect(labelCount("www.lab.example.")).toBe(3);
    expect(labelCount("lab.example.")).toBe(2);
    expect(labelCount("*.lab.example.")).toBe(2);
    expect(labelCount(".")).toBe(0);
  });

  it("sort in the canonical order of RFC 4034 section 6.1: from the rightmost label, a shorter name first", () => {
    // The section's own list, less the two names with escaped octets the lab does not write.
    const ordered = ["example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", "*.z.example."];
    // "*" (0x2a) sorts before the letters, so *.z.example. follows z.example. but precedes any name of letters below it.
    const shuffled = [...ordered].reverse();
    shuffled.sort(compareNames);
    expect(shuffled).toEqual(ordered);
    expect(compareNames("*.z.example.", "a.z.example.")).toBe(-1);
    expect(compareNames("LAB.example.", "lab.EXAMPLE.")).toBe(0);
  });
});

describe("NSEC type bit maps", () => {
  it("write each window, its length and its bits, and read back the types", () => {
    // A, MX, RRSIG, NSEC and type 1234: window 0 is six octets, the high bit first; window 4 has bit 210.
    const b = typeBitmaps([TYPE.A, TYPE.MX, TYPE.RRSIG, TYPE.NSEC, 1234]);
    expect([...b.subarray(0, 8)]).toEqual([0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03]);
    expect([...b.subarray(8, 10)]).toEqual([0x04, 0x1b]);
    expect(b.length).toBe(8 + 2 + 27);
    expect(b[b.length - 1]).toBe(0x20);
    expect(readTypeBitmaps(b)).toEqual([TYPE.A, TYPE.MX, TYPE.RRSIG, TYPE.NSEC, 1234]);
  });
});

describe("NSEC3's hashed owner names (RFC 5155)", () => {
  // JavaScript's radix-32 digits are base32hex's alphabet: the bits, padded on the right to whole digits, as one number.
  const radix32 = (b: Uint8Array) => {
    const digits = Math.ceil((b.length * 8) / 5);
    if (!b.length) return "";
    return (BigInt(`0x${toHex(b)}`) << BigInt(digits * 5 - b.length * 8)).toString(32).padStart(digits, "0");
  };
  // IH(salt, x, k) of section 5, with node's SHA-1 (OpenSSL), not @noble's.
  const ih = (name: string, salt: Uint8Array, k: number) => {
    let h = createHash("sha1").update(nameWire(name)).update(salt).digest();
    for (let i = 0; i < k; i++) h = createHash("sha1").update(h).update(salt).digest();
    return new Uint8Array(h);
  };

  it("writes base32hex unpadded and in lower case, and reads it back in either case, for every length up to 41 octets", () => {
    for (let n = 0; n <= 41; n++) {
      const b = new Uint8Array(randomBytes(n));
      expect(toBase32Hex(b), `${n}`).toBe(radix32(b));
      expect(fromBase32Hex(toBase32Hex(b).toUpperCase())).toEqual(b);
    }
    expect(() => fromBase32Hex("w0")).toThrow("not a base32hex digit");
    // Three digits are 15 bits: one octet and seven bits over, which are not whole octets.
    expect(() => fromBase32Hex("000")).toThrow("not whole octets");
    expect(() => fromBase32Hex("01")).toThrow("not whole octets");
  });

  it("hashes a name as section 5 does, in canonical form, with the salt after each round, for any number of iterations", () => {
    for (const [name, salt, k] of [["lab.example.", "", 0], ["WWW.Lab.Example.", "aabbccdd", 0], ["*.lab.example.", "", 1],
      ["missing.lab.example.", "00ff", 12], ["lab.example.", "", 501]] as const) {
      const s = readSalt(salt);
      expect(toHex(nsec3Hash(name, s, k)), `${name} ${salt} ${k}`).toBe(toHex(ih(name.toLowerCase(), s, k)));
    }
    expect(() => nsec3Hash("lab.example.", new Uint8Array(0), 65536)).toThrow("not an Iterations field");
    expect(() => nsec3Hash("lab.example.", new Uint8Array(0), -1)).toThrow("not an Iterations field");
  });

  it("puts the hash as one label above the zone, and reads it back only from there", () => {
    const h = nsec3Hash("www.lab.example.", new Uint8Array(0), 0);
    const owner = hashedOwner(h, "lab.example.");
    expect(owner).toMatch(/^[0-9a-v]{32}\.lab\.example\.$/);
    expect(hashOfOwner(owner, "lab.example.")).toEqual(h);
    expect(hashOfOwner(owner, "example.")).toBeUndefined();
    expect(hashOfOwner(`x.${owner}`, "lab.example.")).toBeUndefined();
    expect(hashOfOwner("www.lab.example.", "lab.example.")).toBeUndefined();
    expect(parentOf(owner)).toBe("lab.example.");
    expect(parentOf("example.")).toBe(".");
  });

  it("orders hashed owner names as their hashes, base32hex keeping the octets' order", () => {
    const hashes = Array.from({ length: 50 }, () => new Uint8Array(randomBytes(20)));
    const byName = [...hashes].sort((x, y) => compareNames(hashedOwner(x, "lab.example."), hashedOwner(y, "lab.example.")));
    const byOctets = [...hashes].sort((x, y) => toHex(x).localeCompare(toHex(y)));
    expect(byName).toEqual(byOctets);
  });

  it("writes NSEC3 and NSEC3PARAM RDATA as sections 3.2 and 4.2 lay them out, and presents them as sections 3.3 and 4.3 do", () => {
    const next = Uint8Array.from({ length: 20 }, (_, i) => i);
    const nsec3: Nsec3Rdata = { type: "NSEC3", hashAlgorithm: 1, flags: 1, iterations: 12, salt: Uint8Array.of(0xaa, 0xbb), next,
      types: [TYPE.RRSIG, TYPE.A] };
    // Hash algorithm 1, flags 1, iterations 12, a salt of two octets, a next hash of 20, then the type bit maps.
    expect(toHex(rdataWire(nsec3))).toBe(`0101000c02aabb14${toHex(next)}${toHex(typeBitmaps([TYPE.A, TYPE.RRSIG]))}`);
    expect(presentRdata(nsec3)).toBe(`1 1 12 AABB ${toBase32Hex(next).toUpperCase()} A RRSIG`);
    // RFC 9276 section 3.1's recommendation: SHA-1, no flags, no extra iterations, an empty salt written "-".
    const param = { type: "NSEC3PARAM", hashAlgorithm: 1, flags: 0, iterations: 0, salt: new Uint8Array(0) } as const;
    expect(presentRdata(param)).toBe("1 0 0 -");
    expect([...rdataWire(param)]).toEqual([1, 0, 0, 0, 0]);
    expect(() => rdataWire({ ...nsec3, salt: new Uint8Array(256) })).toThrow("longer than 255 octets");
    expect(() => rdataWire({ ...nsec3, next: new Uint8Array(0) })).toThrow("1 to 255 octets");
  });

  it("reads a salt as hexadecimal digits in pairs, or - or nothing for none, and writes it back", () => {
    expect(readSalt("-")).toEqual(new Uint8Array(0));
    expect(readSalt("  ")).toEqual(new Uint8Array(0));
    expect(readSalt("aAbB")).toEqual(Uint8Array.of(0xaa, 0xbb));
    expect(saltText(readSalt("aabb"))).toBe("AABB");
    expect(saltText(new Uint8Array(0))).toBe("-");
    expect(readSalt("ab".repeat(255))).toHaveLength(255);
    for (const bad of ["abc", "zz", "a b", "ab".repeat(256)]) expect(() => readSalt(bad), bad).toThrow();
  });
});

describe("an RRset and its RRSIG's data", () => {
  const a = (last: number, owner = "www.lab.example."): Rr => ({ owner, ttl: 300, rdata: { type: "A", address: Uint8Array.of(10, 0, 0, last) } });
  const fields: Omit<RrsigRdata, "signature"> = { type: "RRSIG", typeCovered: TYPE.A, algorithm: 13, labels: 3, originalTtl: 3600,
    expiration: 2000000000, inception: 1900000000, keyTag: 4242, signer: "Lab.Example." };

  it("orders the records by their RDATA and drops a duplicate (RFC 4034 section 6.3)", () => {
    expect(canonicalRrset([a(9), a(2), a(9), a(5)]).map((r) => (r.rdata as { address: Uint8Array }).address[3])).toEqual([2, 5, 9]);
  });

  it("signs the RRSIG's fields, the signer in lower case, then each record with the Original TTL, in canonical order", () => {
    const data = signedData(fields, [a(9), a(2)]);
    const record = (last: number) => concat(nameWire("www.lab.example."), u16(TYPE.A), u16(1), Uint8Array.of(0, 0, 0x0e, 0x10), u16(4),
      Uint8Array.of(10, 0, 0, last));
    const head = concat(u16(TYPE.A), Uint8Array.of(13, 3), Uint8Array.of(0, 0, 0x0e, 0x10), Uint8Array.of(0x77, 0x35, 0x94, 0x00),
      Uint8Array.of(0x71, 0x3f, 0xb3, 0x00), u16(4242), nameWire("lab.example."));
    expect(toBase64(data)).toBe(toBase64(concat(head, record(2), record(9))));
    expect(toBase64(signedData(fields, [a(2), a(9)]))).toBe(toBase64(data));
  });

  it("puts a wildcard's name in place of the owner when the Labels field is less than the owner's labels", () => {
    const expanded = signedData({ ...fields, labels: 2 }, [a(1, "host.lab.example.")]);
    const wild = signedData({ ...fields, labels: 2 }, [a(1, "*.lab.example.")]);
    expect(toBase64(expanded)).toBe(toBase64(wild));
  });
});

describe("the key tag", () => {
  it("adds the RDATA's 16-bit words and folds the carry back once (Appendix B, erratum 4552)", () => {
    // Words that sum past 16 bits: 0xffff + 0x0002 = 0x10001, folded to 0x0002.
    expect(keyTag(Uint8Array.of(0xff, 0xff, 3, 8, 0x00, 0x02, 0xfc, 0xf8))).toBe(((0xffff + 0x0002 + 0x0308 + 0xfcf8) & 0xffff) + 2);
    expect(() => keyTag(Uint8Array.of(1, 0, 3, 1, 9, 9))).toThrow("algorithm 1");
  });
});

describe("the presentation format", () => {
  it("writes addresses, times and RDATA as zone files have them", () => {
    expect(ipv4Text(Uint8Array.of(10, 0, 0, 1))).toBe(["10", "0", "0", "1"].join("."));
    expect(ipv6Text(Uint8Array.of(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80))).toBe("2001:db8::80");
    expect(ipv6Text(Uint8Array.of(0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1))).toBe("2001:db8:1::1:0:1");
    expect(rrsigTime(1440021600)).toBe("20150819220000");
    expect(readRrsigTime("20150819220000")).toBe(1440021600);
    expect(presentRdata({ type: "TXT", strings: ['say "hi" \\ there'] })).toBe('"say \\"hi\\" \\\\ there"');
    expect(presentRdata({ type: "NSEC", next: "b.lab.example.", types: [TYPE.NSEC, TYPE.A, TYPE.RRSIG] })).toBe("b.lab.example. A RRSIG NSEC");
    expect(presentRr({ owner: "lab.example.", ttl: 3600, rdata: { type: "DS", keyTag: 1, algorithm: 13, digestType: 2,
      digest: Uint8Array.of(0xab, 0xcd) } })).toBe("lab.example. 3600 IN DS 1 13 2 ABCD");
    expect(toBase64(fromBase64("AAEC"))).toBe("AAEC");
    expect(() => fromBase64("not base64!")).toThrow();
  });
});

describe("a response's octets", () => {
  const soa: Rr = { owner: "lab.example.", ttl: 3600, rdata: { type: "SOA", mname: "ns1.lab.example.", rname: "hostmaster.lab.example.",
    serial: 1, refresh: 2, retry: 3, expire: 4, minimum: 5 } };
  const nsec: Rr = { owner: "lab.example.", ttl: 3600, rdata: { type: "NSEC", next: "ns1.lab.example.", types: [TYPE.SOA] } };

  it("compresses owner names and the names in an SOA, and not an NSEC's next name", () => {
    const r: Response = { qname: "missing.lab.example.", qtype: "A", rcode: "NXDOMAIN", answer: [], authority: [soa, nsec] };
    const w = responseWire(r);
    // Header 12; question: missing.lab.example. (21) and type and class (4).
    expect([...w.subarray(0, 12)]).toEqual([0, 0, 0x84, 0x03, 0, 1, 0, 0, 0, 2, 0, 1]);
    // The SOA's owner points at lab.example. inside the question name, at offset 12 + 8.
    expect([...w.subarray(37, 39)]).toEqual([0xc0, 20]);
    // Then type, class and TTL; the RDATA's length: ns1 then a pointer (6), hostmaster then a pointer (13), five numbers (20).
    expect([...w.subarray(47, 49)]).toEqual([0, 39]);
    // The NSEC's next name is written whole: 17 octets, then its one-window bit map of one octet (3).
    const nsecAt = 49 + 39;
    expect([...w.subarray(nsecAt, nsecAt + 2)]).toEqual([0xc0, 20]);
    expect([...w.subarray(nsecAt + 10, nsecAt + 12)]).toEqual([0, 17 + 3]);
    expect(w.length).toBe(nsecAt + 12 + 20 + 11);
    expect(responseSize(r)).toBe(w.length);
    // The OPT record: root, type 41, the payload as its class, the DO bit, no options.
    expect([...w.subarray(w.length - 11)]).toEqual([0, 0, 41, EDNS_PAYLOAD >> 8, EDNS_PAYLOAD & 0xff, 0, 0, 0x80, 0, 0, 0]);
  });
});
