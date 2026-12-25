/**
 * Knot DNS 3.6.3 signs the DNSSEC lab's zone, and the page's validator validates what it signed (checklist row 4.4j.10,
 * CI job knot-dnssec): the first of the lab's comparisons in which the other implementation makes the zone and the page
 * reads it. Skipped unless KNOT_UNSIGNED_DIR or KNOT_DIR is set.
 *
 * With KNOT_UNSIGNED_DIR, it writes the lab's zone unsigned, lab.example.zone: the SOA, NS and TXT at the apex, the A of
 * ns1 and the A, AAAA and SSHFP of www that zone.ts signs (`zoneData`; the SSHFP of host keys from fixed seeds, so that
 * the two runs of this file have the same), for tools/dnssec/knot/sign_zones.sh, in which Knot's
 * kzonesign signs it, with no network, with each of the page's four algorithms (8, 13, 15 and 18, ML-DSA-44), once with
 * NSEC and once with NSEC3, its keys Knot's own, made then, as if at `SIGNED_AT`, and keymgr gives each KSK's DS.
 *
 * With KNOT_DIR, it reads what sign_zones.sh wrote (cases.tsv, and each case's zone file and DS line) with the lab's
 * zone file reader (zoneFile.ts), and for each of the eight zones:
 *
 * - holds what Knot made to what is pinned: two keys of the case's algorithm, a KSK (flags 257) and a ZSK (256), the
 *   public keys of the lab's lengths (RSA's a 2048-bit modulus and the exponent 65537); the DS the KSK's, SHA-256; every
 *   RRset signed once, the DNSKEY RRset by the KSK and every other by the ZSK, each RRSIG of the algorithm, its signature
 *   of the algorithm's length, valid from 90 minutes before the signing time to 14 days after it (Knot's defaults: the
 *   policy sets neither); the lab's own records as they were given, the SOA's serial unchanged; and the denial of
 *   existence: three NSEC records in a ring, or an NSEC3PARAM "1 0 0 -" (RFC 9276's parameters, Knot's defaults) and an
 *   NSEC3 of those parameters at the hash of each of the three names;
 * - validates it from the DS as the page does, step by step (RFC 4035 section 5, and RFC 5155 section 8 for NSEC3), at
 *   the signing time: every step passes and every answer is secure;
 * - and refuses it with one byte of an RRSIG's signature changed: the A RRset's at the A RRset's RRSIG, that answer alone
 *   bogus, and the DNSKEY RRset's at the DNSKEY RRset's RRSIG, where the chain stops and every answer is bogus.
 */
import { describe, expect, it } from "vitest";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ALGORITHMS, isAlgorithmNumber, readRsaDnskey, type AlgorithmNumber } from "./algorithms";
import { HOST_KEY_NAMES, makeHostKey, sshfpOf } from "./sshfp";
import { STEP, validate } from "./validate";
import { dsDigest, hashedOwner, keyTag, labelCount, nsec3Hash, rdataWire, rrsigTime, TYPE, type DnskeyRdata, type Rr, type RrsigRdata } from "./wire";
import { ordered, ORIGIN, rrset, rrsetsOf, rrsigsOf, zoneData, zoneFile } from "./zone";
import { readDs, readZoneFile } from "./zoneFile";

const UNSIGNED = process.env.KNOT_UNSIGNED_DIR;
const DIR = process.env.KNOT_DIR;

/** The time Knot signs at (kzonesign -t), 2026-12-04, the validator's time of the lab's exported zones: so a run reads no clock. */
const SIGNED_AT = Date.UTC(2026, 11, 4) / 1000;
/** The unsigned zone's SOA serial: the signing day, and 01. */
const SERIAL = Number(`${rrsigTime(SIGNED_AT).slice(0, 8)}01`);
/** www's SSHFP records, of two host keys made from fixed seeds: test values, whose private halves nothing keeps. */
const SSHFP = HOST_KEY_NAMES.map((n) => sshfpOf(makeHostKey(n, (k) => new Uint8Array(k).fill(7))));
/** Knot's RRSIG validity by default: from 90 minutes before the signing time (its inception "in the past") for 14 days. */
const INCEPTION_BEFORE = 90 * 60;
const LIFETIME = 14 * 86400;

interface KnotCase { case: string; algorithm: AlgorithmNumber; mnemonic: string; denial: "nsec" | "nsec3"; now: number }

function readCases(dir: string): KnotCase[] {
  const [head, ...lines] = readFileSync(join(dir, "cases.tsv"), "utf8").split("\n").filter(Boolean);
  if (head !== ["case", "algorithm", "mnemonic", "denial", "now"].join("\t")) throw new Error(`cases.tsv's head is ${head}`);
  return lines.map((line) => {
    const [c, algorithm, mnemonic, denial, now] = line.split("\t");
    const a = Number(algorithm);
    if (!isAlgorithmNumber(a) || (denial !== "nsec" && denial !== "nsec3")) throw new Error(`cases.tsv: ${line}`);
    return { case: c, algorithm: a, mnemonic, denial, now: Number(now) };
  });
}

const cases = DIR ? readCases(DIR) : [];
const zoneOf = (c: KnotCase) => readZoneFile(readFileSync(join(DIR!, `${c.case}.zone`), "utf8"));
const dsOfCase = (c: KnotCase) => readDs(readFileSync(join(DIR!, `${c.case}.ds`), "utf8"), ORIGIN);

const isDnskey = (r: Rr): r is Rr & { rdata: DnskeyRdata } => r.rdata.type === "DNSKEY";
const isRrsig = (r: Rr): r is Rr & { rdata: RrsigRdata } => r.rdata.type === "RRSIG";
const DNSSEC_TYPES = new Set(["DNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM"]);
const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i] ^= 0x01;
  return o;
};
/** The zone with one byte of the signature of the RRSIG at `owner` covering `type` changed. */
const withSignatureChanged = (records: readonly Rr[], owner: string, type: number) => records.map((r) => (
  isRrsig(r) && r.owner === owner && r.rdata.typeCovered === type ? { ...r, rdata: { ...r.rdata, signature: flip(r.rdata.signature, 10) } } : r));

const STEPS = {
  nsec: [STEP.anchor, STEP.dnskeys, STEP.ds, STEP.dnskeySig, STEP.answer, STEP.answerSig, STEP.nxdomain, STEP.nxName, STEP.nxWildcard,
    STEP.nodata, STEP.nodataType],
  nsec3: [STEP.anchor, STEP.dnskeys, STEP.ds, STEP.dnskeySig, STEP.answer, STEP.answerSig, STEP.nxdomain, STEP.nx3Encloser, STEP.nx3Name,
    STEP.nx3Wildcard, STEP.nodata, STEP.nodata3Type],
};

describe.skipIf(!UNSIGNED)("the lab's zone, unsigned, for Knot DNS to sign", () => {
  it("writes lab.example.zone: the SOA, NS and TXT at the apex, the A of ns1 and the A, AAAA and two SSHFP of www", () => {
    mkdirSync(UNSIGNED!, { recursive: true });
    const records = zoneData(ORIGIN, SERIAL, SSHFP);
    const text = zoneFile(records, `${ORIGIN} unsigned: the records the DNSSEC lab signs, for Knot DNS to sign\nA model zone for a test; no server serves it.`);
    expect(readZoneFile(text)).toEqual(ordered(records));
    writeFileSync(join(UNSIGNED!, "lab.example.zone"), text);
  });
});

describe.skipIf(!DIR)("Knot DNS 3.6.3's zones, validated by the page from their DS", () => {
  it("has the eight zones Knot signed, each algorithm with NSEC and with NSEC3, at the time the run gave it", () => {
    expect(cases.map((c) => c.case)).toEqual(["8-nsec", "8-nsec3", "13-nsec", "13-nsec3", "15-nsec", "15-nsec3", "18-nsec", "18-nsec3"]);
    expect(cases.map((c) => c.mnemonic)).toEqual(["rsasha256", "rsasha256", "ecdsap256sha256", "ecdsap256sha256", "ed25519", "ed25519",
      "mldsa44", "mldsa44"]);
    for (const c of cases) expect(c.now, c.case).toBe(SIGNED_AT);
  });

  for (const c of cases) {
    const a = ALGORITHMS[c.algorithm];

    it(`${c.case}: Knot's zone (${a.mnemonic}, ${c.denial.toUpperCase()}) holds what is pinned, and validates from its DS, every step passing`, () => {
      const records = zoneOf(c);
      const anchor = dsOfCase(c);
      // Two keys of the algorithm, the KSK and the ZSK, of the lengths the lab's are.
      const keys = records.filter(isDnskey).map((r) => r.rdata);
      expect(keys.map((k) => k.flags).sort()).toEqual([256, 257]);
      for (const k of keys) {
        expect([k.protocol, k.algorithm]).toEqual([3, c.algorithm]);
        if (c.algorithm === 8) {
          const rsa = readRsaDnskey(k.publicKey)!;
          expect([rsa.bits, rsa.e]).toEqual([2048, 65537n]);
        }
        expect(k.publicKey.length).toBe(a.publicKeyOctets);
      }
      const ksk = keys.find((k) => k.flags === 257)!;
      const zsk = keys.find((k) => k.flags === 256)!;
      const kskTag = keyTag(rdataWire(ksk));
      const zskTag = keyTag(rdataWire(zsk));
      // keymgr's DS is the KSK's, SHA-256.
      expect([anchor.keyTag, anchor.algorithm, anchor.digestType]).toEqual([kskTag, c.algorithm, 2]);
      expect(anchor.digest).toEqual(dsDigest(ORIGIN, rdataWire(ksk)));
      // Every RRset signed once: the DNSKEY RRset by the KSK, the others by the ZSK, over Knot's default period.
      const sets = rrsetsOf(records);
      expect(records.filter(isRrsig)).toHaveLength(sets.length);
      for (const [owner, type] of sets) {
        const sigs = rrsigsOf(records, owner, type);
        expect(sigs, `${owner} ${type}`).toHaveLength(1);
        const [s] = sigs;
        expect([s.algorithm, s.keyTag, s.labels, s.originalTtl, s.signer], `${owner} ${type}`)
          .toEqual([c.algorithm, type === "DNSKEY" ? kskTag : zskTag, labelCount(owner), rrset(records, owner, type)[0].ttl, ORIGIN]);
        expect([s.inception, s.expiration], `${owner} ${type}`).toEqual([c.now - INCEPTION_BEFORE, c.now + LIFETIME]);
        expect(s.signature.length, `${owner} ${type}`).toBe(a.signatureOctets);
      }
      // The lab's records as they were given, the SOA's serial unchanged.
      expect(ordered(records.filter((r) => !DNSSEC_TYPES.has(r.rdata.type)))).toEqual(ordered(zoneData(ORIGIN, SERIAL, SSHFP)));
      // The denial of existence.
      const names = [ORIGIN, `ns1.${ORIGIN}`, `www.${ORIGIN}`];
      if (c.denial === "nsec") {
        const nsecs = records.filter((r) => r.rdata.type === "NSEC");
        expect(nsecs.map((n) => (n.rdata.type === "NSEC" ? `${n.owner} ${n.rdata.next}` : ""))).toEqual(names.map((n, i) => `${n} ${names[(i + 1) % 3]}`));
        expect(records.some((r) => r.rdata.type === "NSEC3" || r.rdata.type === "NSEC3PARAM")).toBe(false);
      } else {
        const params = records.filter((r) => r.rdata.type === "NSEC3PARAM");
        expect(params.map((p) => p.rdata)).toEqual([{ type: "NSEC3PARAM", hashAlgorithm: 1, flags: 0, iterations: 0, salt: new Uint8Array(0) }]);
        const chain = records.filter((r) => r.rdata.type === "NSEC3");
        expect(chain.map((n) => n.owner).sort()).toEqual(names.map((n) => hashedOwner(nsec3Hash(n, new Uint8Array(0), 0), ORIGIN)).sort());
        for (const n of chain) {
          if (n.rdata.type !== "NSEC3") throw new Error("not an NSEC3");
          expect([n.rdata.hashAlgorithm, n.rdata.flags, n.rdata.iterations, n.rdata.salt.length]).toEqual([1, 0, 0, 0]);
        }
        expect(records.some((r) => r.rdata.type === "NSEC")).toBe(false);
      }
      // The page's validator, from the DS, at the signing time.
      const v = validate(records, anchor, ORIGIN, c.now, c.denial);
      expect(v.steps.map((s) => s.name)).toEqual(STEPS[c.denial]);
      expect(v.steps.filter((s) => !s.ok)).toEqual([]);
      expect(v.firstFailure).toBeUndefined();
      expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "secure", nodata: "secure" });
    });

    it(`${c.case}: with a byte of an RRSIG's signature changed, the page refuses Knot's zone where RFC 4035 section 5.3 does`, () => {
      const records = zoneOf(c);
      const anchor = dsOfCase(c);
      const zsk = records.filter(isDnskey).find((k) => k.rdata.flags === 256)!.rdata;
      const answer = validate(withSignatureChanged(records, `www.${ORIGIN}`, TYPE.A), anchor, ORIGIN, c.now, c.denial);
      expect(answer.firstFailure).toBe(STEP.answerSig);
      expect(answer.steps.find((s) => s.name === STEP.answerSig)!.note)
        .toBe(`the signature does not verify under the DNSKEY with key tag ${keyTag(rdataWire(zsk))}`);
      expect(answer.verdicts).toEqual({ dnskeys: "secure", answer: "bogus", nxdomain: "secure", nodata: "secure" });
      const keys = validate(withSignatureChanged(records, ORIGIN, TYPE.DNSKEY), anchor, ORIGIN, c.now, c.denial);
      expect([keys.firstFailure, keys.stopped]).toEqual([STEP.dnskeySig, STEP.dnskeySig]);
      expect(keys.verdicts).toEqual({ dnskeys: "bogus", answer: "bogus", nxdomain: "bogus", nodata: "bogus" });
    });
  }
});
