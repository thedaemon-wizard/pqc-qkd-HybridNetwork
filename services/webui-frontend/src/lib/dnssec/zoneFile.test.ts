/**
 * The lab's zone file reader (checklist row 4.4j.10), by which the zones Knot DNS signs in CI are read: it reads back
 * every record the lab's own writer writes, for each algorithm, with NSEC and with NSEC3 (a salt and the Opt-Out flag
 * among them), to the same records, which validate as the lab's own do; it reads the lines Knot DNS 3.6.3's zone dump
 * writes (no class, owners padded with spaces and a tab, ";;" comments, a ";" inside a quoted string) and the DS lines
 * its keymgr writes (no TTL); and it refuses, with the line and a reason, what the lab's model does not hold.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ALGORITHM_NUMBERS, type AlgorithmNumber } from "./algorithms";
import { validate } from "./validate";
import { keyTag, presentRr, rdataWire, readSalt, toBase64, toHex, type Rr } from "./wire";
import { dsLine, makeKeys, NSEC, NSEC3_DEFAULT, ordered, ORIGIN, signZone, zoneData, zoneFile, type Denial } from "./zone";
import { readDs, readZoneFile } from "./zoneFile";

const seeded = (label: string) => {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
};
const NOW = Date.UTC(2026, 11, 4) / 1000;
const DENIALS: [string, Denial][] = [
  ["NSEC", NSEC],
  ["NSEC3", NSEC3_DEFAULT],
  ["NSEC3 with a salt and the Opt-Out flag", { ...NSEC3_DEFAULT, salt: readSalt("AABBCCDD"), optOut: true } as Denial],
];
/** The documentation addresses of zone.ts, written out as the zone file has them. */
const NS1 = [192, 0, 2, 53].join(".");
const WWW = [192, 0, 2, 80].join(".");

describe.each(ALGORITHM_NUMBERS.map((a) => [a] as const))("algorithm %i", (algorithm: AlgorithmNumber) => {
  it.each(DENIALS)("reads back the zone the lab signs with %s, record for record, and it validates as the lab's own", async (_, denial) => {
    const keys = await makeKeys(algorithm, seeded(`keys ${algorithm}`));
    const zone = await signZone(keys, { origin: ORIGIN, inception: NOW - 3600, expiration: NOW + 30 * 86400, serial: 2026120401, denial });
    const text = zoneFile(zone.records, "a comment, which the reader skips");
    const read = readZoneFile(text);
    expect(read).toEqual(ordered(zone.records));
    expect(read.map(presentRr)).toEqual(text.split("\n").filter((l) => l && !l.startsWith(";")));
    expect(readDs(dsLine(ORIGIN, zone.ds), ORIGIN)).toEqual(zone.ds);
    const v = validate(read, zone.ds, ORIGIN, NOW, denial.kind);
    expect(v.firstFailure).toBeUndefined();
    expect(v.verdicts).toEqual(validate(zone.records, zone.ds, ORIGIN, NOW, denial.kind).verdicts);
  });
});

describe("the lines Knot DNS writes", () => {
  /**
   * A record as Knot DNS 3.6.3's zone dump writes it: the owner padded with spaces to 20 characters, then a tab, the TTL,
   * the type and the RDATA, with no class, an NSEC3's next hashed owner name in lower case.
   */
  const knotLine = (rr: Rr) => {
    const [owner, ttl, , type, ...rdata] = presentRr(rr).split(" ");
    if (type === "NSEC3") rdata[4] = rdata[4].toLowerCase();
    return `${owner.padEnd(20)}\t${ttl}\t${type}\t${rdata.join(" ")}`;
  };
  /** A zone in the layout of Knot's dump: a ";;" header, the data, the signatures, the chain, ";;" comments between them. */
  const knotDump = (records: readonly Rr[]) => {
    const isSig = (r: Rr) => r.rdata.type === "RRSIG";
    const isChain = (r: Rr) => r.rdata.type === "NSEC" || r.rdata.type === "NSEC3";
    const chain = records.some((r) => r.rdata.type === "NSEC3") ? "NSEC3" : "NSEC";
    return [";; Zone dump (Knot DNS 3.6.3)", ...records.filter((r) => !isSig(r) && !isChain(r)).map(knotLine),
      ";; DNSSEC signatures", ...records.filter(isSig).map(knotLine), `;; DNSSEC ${chain} chain`, ...records.filter(isChain).map(knotLine),
      `;; Written ${records.length} records`, ";; Time 2026-12-18 01:50:32 UTC", ""].join("\n");
  };

  it.each(DENIALS)("reads the lab's zone with %s laid out as Knot's dump lays it out, to the same records", async (_, denial) => {
    const keys = await makeKeys(15, seeded("keys knot"));
    const zone = await signZone(keys, { origin: ORIGIN, inception: NOW - 5400, expiration: NOW + 14 * 86400, serial: 2026120401, denial });
    const text = knotDump(ordered(zone.records));
    // The TXT's ";" is inside its quotes: the comment it would start is no comment.
    expect(text).toContain(`\tTXT\t"a model zone, signed in a browser tab; no server serves it"`);
    expect(text).not.toMatch(/\tIN\t/);
    const read = readZoneFile(text);
    expect([...read].sort((a, b) => presentRr(a).localeCompare(presentRr(b))))
      .toEqual([...zone.records].sort((a, b) => presentRr(a).localeCompare(presentRr(b))));
    expect(validate(read, zone.ds, ORIGIN, NOW, denial.kind).firstFailure).toBeUndefined();
  });

  it("reads keymgr's DS line, which has no TTL and gives the digest in lower case, and only a DS at the zone's apex", async () => {
    const zone = await signZone(await makeKeys(15, seeded("keys ds")), { origin: ORIGIN, inception: NOW - 5400, expiration: NOW + 86400,
      serial: 2026120401 });
    const line = `${ORIGIN} DS ${zone.ds.keyTag} 15 2 ${toHex(zone.ds.digest)}\n`;
    expect(readDs(line, ORIGIN)).toEqual(zone.ds);
    expect(zone.ds.keyTag).toBe(keyTag(rdataWire(zone.ksk)));
    expect(() => readDs(`${line}${line}`, ORIGIN)).toThrow("holds 2 records, not one DS");
    expect(() => readDs(`${ORIGIN} 3600 TXT "x"`, ORIGIN)).toThrow("is a TXT record, not a DS");
    expect(() => readDs(line.replace(ORIGIN, "other.example."), ORIGIN)).toThrow(`not at ${ORIGIN}`);
  });

  it("reads an RRSIG's times as seconds too, base64 and hexadecimal over several tokens, AAAA in its forms and TXT's escapes", () => {
    const signature = toBase64(new Uint8Array(64).fill(7));
    const [sig] = readZoneFile(`${ORIGIN} 3600 RRSIG A 15 2 3600 1797379200 1796337000 29637 ${ORIGIN} ${signature.slice(0, 20)} `
      + signature.slice(20));
    if (sig.rdata.type !== "RRSIG") throw new Error("not an RRSIG");
    expect([sig.rdata.expiration, sig.rdata.inception, sig.rdata.signature]).toEqual([1797379200, 1796337000, new Uint8Array(64).fill(7)]);
    const [ds] = readZoneFile(`${ORIGIN} 3600 IN DS 2371 13 2 1F987CC6583E9299 0F81D13F20C5E3F9 0d3a0f7a84e6d1e0 3963ECE48A0DF5B9`);
    if (ds.rdata.type !== "DS") throw new Error("not a DS");
    expect(toHex(ds.rdata.digest)).toBe("1f987cc6583e92990f81d13f20c5e3f90d3a0f7a84e6d1e03963ece48a0df5b9");
    const v6 = (s: string) => {
      const [r] = readZoneFile(`www.${ORIGIN} 3600 AAAA ${s}`);
      return r.rdata.type === "AAAA" ? [...r.rdata.address] : [];
    };
    const db8 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80];
    expect(v6("2001:db8::80")).toEqual(db8);
    expect(v6("2001:0DB8:0:0:0:0:0:80")).toEqual(db8);
    expect(v6("::1")).toEqual([...new Array(15).fill(0), 1]);
    expect(v6("::")).toEqual(new Array(16).fill(0));
    const [txt] = readZoneFile(`${ORIGIN} 3600 IN TXT "say \\"no\\"" \\065b c\\;d`);
    expect(txt.rdata).toEqual({ type: "TXT", strings: ['say "no"', "Ab", "c;d"] });
    // In either order, the TTL and the class, as RFC 1035 section 5.1 allows.
    expect(readZoneFile(`${ORIGIN} IN 3600 NS ns1.${ORIGIN}`)).toEqual(readZoneFile(`${ORIGIN} 3600 IN NS ns1.${ORIGIN}`));
    expect(readZoneFile(`${ORIGIN} NS ns1.${ORIGIN}`, { defaultTtl: 60 })[0].ttl).toBe(60);
    expect(readZoneFile(`ns1.${ORIGIN} 3600 A ${NS1}`)[0].rdata).toEqual({ type: "A", address: Uint8Array.of(192, 0, 2, 53) });
  });
});

describe("what the lab's model does not hold", () => {
  const refuses = (text: string, why: string | RegExp) => expect(() => readZoneFile(text), text).toThrow(why);

  it("refuses directives, parentheses, a line without its owner, names outside the model and a TTL nothing gives", () => {
    refuses(`$ORIGIN ${ORIGIN}`, "line 1: the directive $ORIGIN is not read");
    refuses("$TTL 3600", "the directive $TTL is not read");
    refuses(`${ORIGIN} 3600 SOA ns1.${ORIGIN} hostmaster.${ORIGIN} ( 1 2 3 4 5 )`, "in parentheses, is not read");
    refuses(`${ORIGIN} 3600 NS ns1.${ORIGIN}\n\t3600 NS ns2.${ORIGIN}`, "line 2: a line that leaves its owner out");
    refuses(`www 3600 A ${WWW}`, "www is not an absolute name");
    refuses(`WWW.lab.example. 3600 A ${WWW}`, "is not in lower case");
    refuses(`www.lab.example. 3600 CNAME other.example.`, "CNAME is not a type the lab names");
    refuses(`${ORIGIN} 3600 CH TXT "x"`, "the class CH is not IN");
    refuses(`${ORIGIN} NS ns1.${ORIGIN}`, "the line gives no TTL, and nothing gives one");
    refuses(`${ORIGIN} 3600 TXT "unclosed`, "a quoted string is not closed");
    refuses(`${ORIGIN} 3600`, "the line has no type");
    refuses(`${ORIGIN} 4294967295 NS ns1.${ORIGIN}`, "is not 0 to 2147483647 seconds");
  });

  it("refuses a type the lab has no RDATA for, Knot's CDS and CDNSKEY among them", () => {
    refuses(`${ORIGIN} 3600 TYPE59 \\# 0`, "the lab has no RDATA for type 59");
    refuses(`${ORIGIN} 3600 CDS 0 0 0 00`, "CDS is not a type the lab names");
    refuses(`${ORIGIN} 3600 ZONEMD 1 1 1 00`, "ZONEMD is not a type the lab names");
    refuses(`${ORIGIN} 3600 NSEC ns1.${ORIGIN} NS SOA CDS`, "CDS is not a type the lab names");
  });

  it("refuses RDATA that does not read", () => {
    refuses(`www.${ORIGIN} 3600 A ${[192, 0, 2, 80, 1].join(".")}`, "is not an IPv4 address");
    refuses(`www.${ORIGIN} 3600 A ${[192, 0, 2, 256].join(".")}`, "is not an IPv4 address");
    refuses(`www.${ORIGIN} 3600 AAAA 2001:db8::80::1`, "is not an IPv6 address");
    refuses(`www.${ORIGIN} 3600 AAAA 2001:db8:0:0:0:0:0:0:80`, "is not an IPv6 address");
    refuses(`www.${ORIGIN} 3600 AAAA ::ffff:${[192, 0, 2, 80].join(".")}`, "is not an IPv6 address");
    refuses(`${ORIGIN} 3600 DNSKEY 257 3 15 not*base64`, "the public key is not base64");
    refuses(`${ORIGIN} 3600 DS 1 15 2 ABC`, "the digest is not pairs of hexadecimal digits");
    refuses(`${ORIGIN} 3600 TXT "\\001"`, "not printable ASCII");
    refuses(`${ORIGIN} 3600 NS "ns1.${ORIGIN}"`, "only a TXT record's RDATA is quoted here");
    refuses(`${ORIGIN} 3600 NSEC3PARAM 1 0 0`, "the RDATA has 3 fields, not 4");
    refuses(`${ORIGIN} 3600 NSEC3 1 0 0 - not-base32hex A`, "is not base32hex");
    refuses(`${ORIGIN} 3600 NSEC3PARAM 1 0 65536 -`, "the iterations 65536 is not an unsigned 16-bit number");
    refuses(`${ORIGIN} 3600 RRSIG A 15 2 3600 2026121800000 20261203223000 1 ${ORIGIN} AAAA`, "the expiration 2026121800000 is not");
  });

  it("names the line it stops at, the records before it read", () => {
    const good = `${ORIGIN} 3600 NS ns1.${ORIGIN}`;
    expect(readZoneFile(`${good}\n; a comment\n\n${good}`)).toHaveLength(2);
    refuses(`${good}\n; a comment\n${ORIGIN} 3600 MX 10`, /^line 3: the RDATA has 1 field, not 2/);
  });

  it("holds the unsigned zone the lab gives Knot to sign, and the lab writes it so", () => {
    const records = zoneData(ORIGIN, 2026120401);
    expect(readZoneFile(zoneFile(records, "unsigned"))).toEqual(ordered(records) as Rr[]);
  });
});
