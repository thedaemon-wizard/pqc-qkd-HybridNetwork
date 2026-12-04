/**
 * The DNSSEC lab's run (checklist rows 4.4j.3 and 4.4j.2): for each of the four algorithms, the zone lab.example. signed
 * and validated from its DS, every step passing, and each way of breaking it refused at the step RFC 4035 names, for the
 * reason it names; the validator's other checks of section 5.3.1, each made to fail on its own; the responses' octets
 * equal to the table of the four algorithms; and the zone file holding every record the validator read.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ALGORITHM_NUMBERS, ALGORITHMS, atOnce, type AlgorithmNumber } from "./algorithms";
import { DNSSEC_TAMPERS, OLD_ALGORITHM, runDnssec, SIZE_TABLE, sizesFor, strayKeyTag, timesAround } from "./lab";
import { EDNS_PAYLOAD } from "./message";
import { checkRrsigs, covers, STEP } from "./validate";
import { presentRr, TYPE, ZONE_KEY_FLAG, type DnskeyRdata, type NsecRdata, type Rr, type RrsigRdata } from "./wire";
import { makeKeys, ORIGIN, rrset, rrsigsOf, zoneFile } from "./zone";

const seeded = (label: string) => {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
};
const NOW = Date.UTC(2026, 11, 4, 12) / 1000;
const DAY = 86400;
const keysOf = new Map<AlgorithmNumber, Awaited<ReturnType<typeof makeKeys>>>();
const keys = async (a: AlgorithmNumber) => {
  if (!keysOf.has(a)) keysOf.set(a, await makeKeys(a, seeded(`keys ${a}`)));
  return keysOf.get(a)!;
};

describe.each(ALGORITHM_NUMBERS.map((a) => [a, ALGORITHMS[a].mnemonic] as const))("algorithm %i, %s", (algorithm) => {
  it("signs the zone and validates it from its DS, every step passing and every answer secure", async () => {
    const run = await runDnssec({ keys: await keys(algorithm), now: NOW, random: seeded("run") });
    const v = run.validation;
    expect(v.steps.map((s) => s.name)).toEqual([STEP.anchor, STEP.dnskeys, STEP.ds, STEP.dnskeySig, STEP.answer, STEP.answerSig,
      STEP.nxdomain, STEP.nxName, STEP.nxWildcard, STEP.nodata, STEP.nodataType]);
    expect(v.steps.filter((s) => !s.ok)).toEqual([]);
    expect(v.firstFailure).toBeUndefined();
    expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "secure", nodata: "secure" });
    // The keys: a KSK (257) and a ZSK (256) of the algorithm, the DS the KSK's, SHA-256.
    expect([run.zone.ksk.flags, run.zone.zsk.flags, run.zone.ksk.algorithm, run.zone.zsk.algorithm]).toEqual([257, 256, algorithm, algorithm]);
    expect([run.anchor.keyTag, run.anchor.algorithm, run.anchor.digestType]).toEqual([run.zone.kskTag, algorithm, 2]);
    expect(run.zone.ksk.publicKey.length).toBe(ALGORITHMS[algorithm].publicKeyOctets);
    // The DNSKEY RRset is signed by the KSK alone, the rest by the ZSK, every RRSIG of the algorithm.
    const sigs = run.published.filter((r): r is Rr & { rdata: RrsigRdata } => r.rdata.type === "RRSIG").map((r) => r.rdata);
    expect(sigs).toHaveLength(10);
    for (const s of sigs) {
      expect(s.keyTag).toBe(s.typeCovered === TYPE.DNSKEY ? run.zone.kskTag : run.zone.zskTag);
      expect(s.signature.length).toBe(ALGORITHMS[algorithm].signatureOctets);
      expect(s.signer).toBe(ORIGIN);
    }
    // Three names, three NSEC records in a ring, the apex's naming the types there.
    const nsecs = run.published.filter((r): r is Rr & { rdata: NsecRdata } => r.rdata.type === "NSEC");
    expect(nsecs.map((n) => `${n.owner} ${n.rdata.next}`)).toEqual([`${ORIGIN} ns1.${ORIGIN}`, `ns1.${ORIGIN} www.${ORIGIN}`, `www.${ORIGIN} ${ORIGIN}`]);
    expect(nsecs[0].rdata.types).toEqual([TYPE.NS, TYPE.SOA, TYPE.TXT, TYPE.RRSIG, TYPE.NSEC, TYPE.DNSKEY]);
  });

  it("computes the four responses' octets as the table of the four algorithms has them", async () => {
    const run = await runDnssec({ keys: await keys(algorithm), now: NOW, random: seeded("run") });
    expect(run.validation.sizes).toEqual(sizesFor(algorithm).responses);
    expect(SIZE_TABLE.find((s) => s.algorithm === algorithm)!.responses).toEqual(run.validation.sizes);
  });

  it.each(DNSSEC_TAMPERS.map((t) => [t.id, t.refusedAt] as const))("refuses %s at %s", async (tamper, refusedAt) => {
    const run = await runDnssec({ keys: await keys(algorithm), now: NOW, tamper, random: seeded(`run ${tamper}`) });
    const v = run.validation;
    expect(v.firstFailure).toBe(refusedAt);
    const failed = v.steps.filter((s) => !s.ok);
    const note = failed[0].note;
    switch (tamper) {
      case "rrsig-byte":
        expect(note).toBe(`the signature does not verify under the DNSKEY with key tag ${run.zone.zskTag}`);
        break;
      case "expired":
        expect(note).toMatch(/^it expired at .*, before the validator's time/);
        break;
      case "not-yet-valid":
        expect(note).toMatch(/^its inception, .*, is after the validator's time/);
        break;
      case "key-tag":
        expect(note).toBe(`no DNSKEY the validator trusts has its key tag ${strayKeyTag(run.zone)} and algorithm ${algorithm} (${ALGORITHMS[algorithm].mnemonic})`);
        break;
      case "ds-digest":
        expect(note).toMatch(new RegExp(`^the DNSKEY with key tag ${run.zone.kskTag} hashes to [0-9a-f]{16}…, not to the DS's`));
        break;
      case "ds-algorithm":
        expect(run.anchor.algorithm).toBe(OLD_ALGORITHM[algorithm]);
        expect(note).toMatch(new RegExp(`^no DNSKEY has the DS's key tag ${run.anchor.keyTag} and algorithm ${OLD_ALGORITHM[algorithm]} `));
        expect(note).toContain("would treat the zone as insecure instead");
        break;
      case "nsec-missing":
        expect(note).toBe("no NSEC in the response covers missing.lab.example., so nothing proves it does not exist");
        break;
    }
    if (tamper === "ds-digest" || tamper === "ds-algorithm") {
      // The chain stops: nothing below the DS is checked, and every answer is bogus.
      expect(v.stopped).toBe(STEP.ds);
      expect(v.steps.map((s) => s.name)).toEqual([STEP.anchor, STEP.dnskeys, STEP.ds]);
      expect(Object.values(v.verdicts)).toEqual(["bogus", "bogus", "bogus", "bogus"]);
      expect(run.published).toEqual(run.zone.records);
    } else if (tamper === "nsec-missing") {
      // Nothing covers the name or the wildcard; the other answers are secure.
      expect(failed.map((s) => s.name)).toEqual([STEP.nxName, STEP.nxWildcard]);
      expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "bogus", nodata: "secure" });
      expect(run.published.filter((r) => r.rdata.type === "NSEC")).toHaveLength(2);
    } else {
      // Only the A RRset's RRSIG fails, and only the answer is bogus.
      expect(failed.map((s) => s.name)).toEqual([STEP.answerSig]);
      expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "bogus", nxdomain: "secure", nodata: "secure" });
      expect(run.published.length).toBe(run.zone.records.length);
    }
  });
});

describe("the validator's other checks of RFC 4035 section 5.3.1", () => {
  const run = atOnce(runDnssec({ keys: atOnce(makeKeys(13, seeded("checks"))), now: NOW, random: seeded("checks run") }));
  const www = `www.${ORIGIN}`;
  const a = rrset(run.published, www, "A");
  const [sig] = rrsigsOf(run.published, www, "A");
  const keysIn = run.published.filter((r): r is Rr & { rdata: DnskeyRdata } => r.rdata.type === "DNSKEY").map((r) => r.rdata);

  it("passes the RRSIG as it is", () => {
    expect(checkRrsigs(a, [sig], keysIn, ORIGIN, NOW).ok).toBe(true);
  });

  it("fails a signer's name other than the zone's, a type it does not cover, and a Labels field over the owner's", () => {
    expect(checkRrsigs(a, [{ ...sig, signer: "example." }], keysIn, ORIGIN, NOW).note).toBe("the signer's name, example., is not the zone's, lab.example.");
    expect(checkRrsigs(a, [{ ...sig, typeCovered: TYPE.AAAA }], keysIn, ORIGIN, NOW).note).toBe("it covers AAAA, not A");
    expect(checkRrsigs(a, [{ ...sig, labels: 4 }], keysIn, ORIGIN, NOW).note).toBe("its Labels field, 4, is more than the owner's 3 labels");
  });

  it("fails a key without the Zone Key flag, and a validator's time just past the expiration or before the inception", () => {
    const noZoneFlag = keysIn.map((k) => ({ ...k, flags: k.flags & ~ZONE_KEY_FLAG }));
    // Clearing the flag changes the key tag, so the RRSIG names no key: the tag is checked before the flag.
    expect(checkRrsigs(a, [sig], noZoneFlag, ORIGIN, NOW).ok).toBe(false);
    expect(checkRrsigs(a, [sig], keysIn, ORIGIN, sig.expiration + 1).note).toMatch(/^it expired at /);
    expect(checkRrsigs(a, [sig], keysIn, ORIGIN, sig.expiration).ok).toBe(true);
    expect(checkRrsigs(a, [sig], keysIn, ORIGIN, sig.inception - 1).note).toMatch(/^its inception, /);
    expect(checkRrsigs(a, [], keysIn, ORIGIN, NOW).note).toBe("no RRSIG covers it");
  });

  it("reads the times in serial number arithmetic (RFC 1982), across the wrap of 2^32 seconds", () => {
    const wrapped = { ...sig, inception: 0xfffff000, expiration: 0x00001000 };
    expect(checkRrsigs(a, [wrapped], keysIn, ORIGIN, 0xffffff00).note).toBe("the signature does not verify under the DNSKEY with key tag "
      + `${sig.keyTag}`);
    expect(checkRrsigs(a, [wrapped], keysIn, ORIGIN, 0x00002000).note).toMatch(/^it expired at /);
  });
});

describe("the page's periods", () => {
  it("sign from an hour before the validator's time for 30 days, and re-date the broken RRSIG by a day either side", () => {
    const t = timesAround(NOW);
    expect([t.inception, t.expiration]).toEqual([NOW - 3600, NOW + 30 * DAY]);
    expect(t.expired[1]).toBe(NOW - DAY);
    expect(t.notYetValid[0]).toBe(NOW + DAY);
  });
});

describe("NSEC coverage", () => {
  const n = (owner: string, next: string): Rr & { rdata: NsecRdata } => ({ owner, ttl: 3600, rdata: { type: "NSEC", next, types: [] } });

  it("covers a name between the owner and the next name, and wraps at the last NSEC of the chain", () => {
    expect(covers(n(ORIGIN, `ns1.${ORIGIN}`), `missing.${ORIGIN}`, ORIGIN)).toBe(true);
    expect(covers(n(ORIGIN, `ns1.${ORIGIN}`), `*.${ORIGIN}`, ORIGIN)).toBe(true);
    expect(covers(n(ORIGIN, `ns1.${ORIGIN}`), `ns1.${ORIGIN}`, ORIGIN)).toBe(false);
    expect(covers(n(`www.${ORIGIN}`, ORIGIN), `zzz.${ORIGIN}`, ORIGIN)).toBe(true);
    expect(covers(n(`www.${ORIGIN}`, ORIGIN), `www.${ORIGIN}`, ORIGIN)).toBe(false);
    expect(covers(n(`www.${ORIGIN}`, ORIGIN), "zzz.example.", ORIGIN)).toBe(false);
  });
});

describe("the sizes", () => {
  it("give each algorithm its key's and signature's octets, and put only ML-DSA-44's answers over 1232", () => {
    expect(SIZE_TABLE.map((s) => [s.algorithm, s.dnskey, s.rrsig])).toEqual([[8, 264, 287], [13, 68, 95], [15, 36, 95], [18, 1316, 2451]]);
    for (const s of SIZE_TABLE) {
      const over = Object.values(s.responses).some((n) => n > EDNS_PAYLOAD);
      expect(over, `${s.algorithm}`).toBe(s.algorithm === 18);
    }
  });
});

describe("the zone file", () => {
  it("has every record the validator read, one a line, with no private key", async () => {
    const run = await runDnssec({ keys: await keys(15), now: NOW, random: seeded("file") });
    const text = zoneFile(run.published, "a test");
    expect(text.split("\n").filter((l) => l && !l.startsWith(";"))).toHaveLength(run.published.length);
    for (const r of run.published) expect(text).toContain(presentRr(r));
    expect(text).not.toMatch(/Private|PRIVATE/);
  });

  it("makes the same keys from the same random bytes, for the algorithms @noble makes", () => {
    for (const a of [13, 15, 18] as const) {
      const one = atOnce(makeKeys(a, seeded(`same ${a}`)));
      const two = atOnce(makeKeys(a, seeded(`same ${a}`)));
      expect(one.ksk.publicKey).toEqual(two.ksk.publicKey);
      expect(one.ksk.publicKey).not.toEqual(one.zsk.publicKey);
    }
  });
});
