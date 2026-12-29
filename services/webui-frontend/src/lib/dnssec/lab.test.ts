/**
 * The DNSSEC lab's run (checklist rows 4.4j.3, 4.4j.2 and 4.4j.8): for each of the four algorithms, the zone lab.example.
 * signed and validated from its DS, every step passing, and each way of breaking it refused at the step RFC 4035 names,
 * or RFC 5155 section 8 for a break of NSEC3, for the reason it names; the validator's other checks of section 5.3.1, each
 * made to fail on its own; the responses' octets equal to the table of the four algorithms; and the zone file holding
 * every record the validator read. Then the zone signed with NSEC3 (RFC 5155): its chain, its NSEC3PARAM, the answers
 * built from it and validated, the parameters of RFC 9276 and the Opt-Out flag.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ALGORITHM_NUMBERS, ALGORITHMS, atOnce, type AlgorithmNumber } from "./algorithms";
import {
  denialFor, DNSSEC_TAMPERS, ITERATIONS_ABOVE_LIMIT, mismatchedSalt, OLD_ALGORITHM, runDnssec, SIZE_TABLE, sizesFor, sizeTable,
  strayKeyTag, timesAround,
} from "./lab";
import { EDNS_PAYLOAD } from "./message";
import { checkRrsigs, covers, covers3, matches3, NSEC3_ITERATIONS_LIMIT, respond, STEP } from "./validate";
import {
  compareBytes, hashOfOwner, nsec3Hash, presentRr, toBase32Hex, TYPE, ZONE_KEY_FLAG, type DnskeyRdata, type Nsec3ParamRdata,
  type Nsec3Rdata, type NsecRdata, type Rr, type RrsigRdata,
} from "./wire";
import { makeKeys, NSEC, NSEC3_DEFAULT, ORIGIN, rrset, rrsigsOf, zoneFile, type Denial } from "./zone";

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
      case "nsec3-hash": {
        // The hash one bit off differs from www's in its last base32hex digit: the note gives both in full.
        const h = toBase32Hex(nsec3Hash(`www.${ORIGIN}`, new Uint8Array(0), 0));
        expect(note).toMatch(new RegExp(`^no NSEC3 in the response matches the hash of www\\.lab\\.example\\., ${h}: the one that came back is at `
          + "[0-9a-v]{32}, which covers it, as if there were no such name, so nothing proves www\\.lab\\.example\\. has no MX$"));
        expect(note).not.toContain(`at ${h},`);
        break;
      }
      case "nsec3-gap":
        expect(note).toBe("no NSEC3 in the response covers the hash of missing.lab.example. (missing.lab.example. hashes to u2vllqks…), "
          + "so nothing proves missing.lab.example. does not exist");
        break;
      case "nsec3-iterations":
        expect(note).toMatch(/came back and the validator may use none, so nothing proves an encloser of missing\.lab\.example\.: the one at [0-9a-v]{8}…: /);
        expect(note).toMatch(/: its RRSIG holds, but it has 501 iterations: RFC 9276 section 3\.1 says a zone MUST use 0, and above that this validator /);
        expect(note).toMatch(/answers SERVFAIL, as section 3\.2 lets it, with Extended DNS Error 27$/);
        break;
      case "nsec3param":
        expect(note).toBe("no NSEC3 came back, so nothing proves an encloser of missing.lab.example.");
        break;
    }
    // A break of a denial of existence signs the zone with the one it breaks.
    expect(run.denial.kind).toBe(DNSSEC_TAMPERS.find((t) => t.id === tamper)!.denial ?? "nsec");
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
    } else if (tamper === "nsec3-hash") {
      // Only the no-data answer is bogus: the NXDOMAIN's proof does not use www's NSEC3 as a match.
      expect(failed.map((s) => s.name)).toEqual([STEP.nodata3Type]);
      expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "secure", nodata: "bogus" });
    } else if (tamper === "nsec3-gap") {
      expect(failed.map((s) => s.name)).toEqual([STEP.nx3Name]);
      expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "bogus", nodata: "secure" });
    } else if (tamper === "nsec3-iterations" || tamper === "nsec3param") {
      // No NSEC3 the validator may use: every negative answer is bogus, the positive ones secure.
      expect(failed.map((s) => s.name)).toEqual([STEP.nx3Encloser, STEP.nx3Name, STEP.nx3Wildcard, STEP.nodata3Type]);
      expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "bogus", nodata: "bogus" });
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

describe.each(ALGORITHM_NUMBERS.map((a) => [a, ALGORITHMS[a].mnemonic] as const))("algorithm %i, %s, with NSEC3", (algorithm) => {
  const nsec3 = (d: Partial<Denial & { kind: "nsec3" }> = {}): Denial => ({ ...NSEC3_DEFAULT, ...d } as Denial);
  const runOf = async (denial: Denial, tamper: Parameters<typeof runDnssec>[0]["tamper"] = null) =>
    runDnssec({ keys: await keys(algorithm), now: NOW, tamper, random: seeded(`nsec3 ${tamper}`), denial });

  it("signs with an NSEC3PARAM and an NSEC3 at each name's hash, in a ring in hash order, and validates every answer", async () => {
    const run = await runOf(NSEC3_DEFAULT);
    const v = run.validation;
    expect(v.steps.map((s) => s.name)).toEqual([STEP.anchor, STEP.dnskeys, STEP.ds, STEP.dnskeySig, STEP.answer, STEP.answerSig,
      STEP.nxdomain, STEP.nx3Encloser, STEP.nx3Name, STEP.nx3Wildcard, STEP.nodata, STEP.nodata3Type]);
    expect(v.steps.filter((s) => !s.ok)).toEqual([]);
    expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "secure", nodata: "secure" });
    // RFC 9276 section 3.1's parameters, as its example writes them: SHA-1, no flags, no extra iterations, no salt.
    const params = run.published.filter((r) => r.rdata.type === "NSEC3PARAM");
    expect(params.map(presentRr)).toEqual([`${ORIGIN} 3600 IN NSEC3PARAM 1 0 0 -`]);
    expect(run.published.filter((r) => r.rdata.type === "NSEC")).toEqual([]);
    // One NSEC3 for each of the three names, at its hash; each next hashed owner name the following hash, the last's the first's.
    const chain = run.published.filter((r): r is Rr & { rdata: Nsec3Rdata } => r.rdata.type === "NSEC3")
      .sort((x, y) => compareBytes(hashOfOwner(x.owner, ORIGIN)!, hashOfOwner(y.owner, ORIGIN)!));
    const names = [ORIGIN, `ns1.${ORIGIN}`, `www.${ORIGIN}`];
    const hashes = names.map((n) => nsec3Hash(n, new Uint8Array(0), 0)).sort(compareBytes);
    expect(chain.map((n) => hashOfOwner(n.owner, ORIGIN))).toEqual(hashes);
    chain.forEach((n, i) => expect(n.rdata.next).toEqual(hashes[(i + 1) % 3]));
    // The apex's lists its types and RRSIG, never NSEC3 (RFC 5155 section 3.2.1); TTLs as RFC 9077's.
    const apex = chain.find((n) => matches3(n, nsec3Hash(ORIGIN, new Uint8Array(0), 0), ORIGIN))!;
    expect(apex.rdata.types).toEqual([TYPE.NS, TYPE.SOA, TYPE.TXT, TYPE.RRSIG, TYPE.DNSKEY, TYPE.NSEC3PARAM]);
    expect(chain.every((n) => n.ttl === 3600 && n.rdata.flags === 0 && n.rdata.iterations === 0 && n.rdata.hashAlgorithm === 1)).toBe(true);
    // Every RRset signed: the apex's five, ns1's A, www's A and AAAA and the three NSEC3s.
    expect(run.published.filter((r) => r.rdata.type === "RRSIG")).toHaveLength(11);
    // The NXDOMAIN carries the NSEC3 matching lab.example. and those covering missing's and the wildcard's hashes.
    const nx = v.responses.nxdomain.authority.filter((r) => r.rdata.type === "NSEC3");
    expect(nx).toHaveLength(3);
    expect(v.sizes).toEqual(sizesFor(algorithm, NSEC3_DEFAULT).responses);
  });

  it("validates with a salt, which RFC 9276 says SHOULD NOT be used but does not refuse", async () => {
    const salted = nsec3({ salt: Uint8Array.of(0xaa, 0xbb, 0xcc, 0xdd) });
    const run = await runOf(salted);
    expect(run.validation.firstFailure).toBeUndefined();
    expect(run.published.filter((r) => r.rdata.type === "NSEC3PARAM").map(presentRr)).toEqual([`${ORIGIN} 3600 IN NSEC3PARAM 1 0 0 AABBCCDD`]);
    // With this salt lab.example.'s NSEC3 matches the closest encloser and covers both missing's and the wildcard's hashes:
    // the NXDOMAIN carries it alone, each NSEC3 four octets longer than without a salt.
    expect(run.validation.responses.nxdomain.authority.filter((r) => r.rdata.type === "NSEC3")).toHaveLength(1);
    expect(run.validation.sizes).toEqual(sizesFor(algorithm, salted).responses);
    expect(run.validation.sizes.nodata).toBe(sizesFor(algorithm, NSEC3_DEFAULT).responses.nodata + 4);
  });

  it("refuses NSEC3 records with more than 0 iterations, after their RRSIGs hold, as RFC 9276 section 3.2 lets a validator", async () => {
    expect(NSEC3_ITERATIONS_LIMIT).toBe(0);
    const run = await runOf(nsec3({ iterations: 1 }));
    expect(run.validation.firstFailure).toBe(STEP.nx3Encloser);
    expect(run.validation.steps.find((s) => s.name === STEP.nx3Encloser)!.note).toContain("its RRSIG holds, but it has 1 iterations");
    expect(run.validation.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "bogus", nodata: "bogus" });
  });

  it("finds the NXDOMAIN insecure, every step passing, when the NSEC3 covering the next closer name has the Opt-Out flag", async () => {
    const run = await runOf(nsec3({ optOut: true }));
    const v = run.validation;
    expect(v.firstFailure).toBeUndefined();
    expect(v.verdicts).toEqual({ dnskeys: "secure", answer: "secure", nxdomain: "insecure", nodata: "secure" });
    expect(v.steps.find((s) => s.name === STEP.nx3Name)!.note).toMatch(/It has the Opt-Out flag, .* the NXDOMAIN is insecure, not secure, and the AD bit is not set \(RFC 5155 section 9\.2\)$/);
    expect(run.published.filter((r) => r.rdata.type === "NSEC3").every((r) => r.rdata.type === "NSEC3" && r.rdata.flags === 1)).toBe(true);
    // The NSEC3PARAM's flags stay 0 (RFC 5155 section 4.1.2).
    expect(run.published.filter((r): r is Rr & { rdata: Nsec3ParamRdata } => r.rdata.type === "NSEC3PARAM")[0].rdata.flags).toBe(0);
  });

  it("breaks the chain as each NSEC3 break says, every RRSIG of the zone still holding", async () => {
    const good = await runOf(NSEC3_DEFAULT);
    const keysIn = good.published.filter((r): r is Rr & { rdata: DnskeyRdata } => r.rdata.type === "DNSKEY").map((r) => r.rdata);
    const unsigned = (run: Awaited<ReturnType<typeof runOf>>) => [...new Set(run.published.filter((r) => r.rdata.type !== "RRSIG")
      .map((r) => `${r.owner} ${r.rdata.type}`))].filter((k) => {
      const [owner, type] = k.split(" ") as [string, keyof typeof TYPE];
      const set = run.published.filter((r) => r.owner === owner && r.rdata.type === type);
      return !checkRrsigs(set, rrsigsOf(run.published, owner, type), keysIn, ORIGIN, NOW).ok;
    });
    for (const tamper of ["nsec3-hash", "nsec3-gap", "nsec3-iterations", "nsec3param"] as const) {
      const run = await runOf(NSEC3_DEFAULT, tamper);
      expect(unsigned(run), tamper).toEqual([]);
    }
    const www = nsec3Hash(`www.${ORIGIN}`, new Uint8Array(0), 0);
    const hashed = (await runOf(NSEC3_DEFAULT, "nsec3-hash")).published.filter((r): r is Rr & { rdata: Nsec3Rdata } => r.rdata.type === "NSEC3");
    expect(hashed.some((n) => matches3(n, www, ORIGIN))).toBe(false);
    const off = Uint8Array.from(www);
    off[19] ^= 1;
    expect(hashed.some((n) => matches3(n, off, ORIGIN))).toBe(true);
    expect(hashed.some((n) => compareBytes(n.rdata.next, off) === 0)).toBe(true);
    const missing = nsec3Hash(`missing.${ORIGIN}`, new Uint8Array(0), 0);
    const gap = (await runOf(NSEC3_DEFAULT, "nsec3-gap")).published.filter((r): r is Rr & { rdata: Nsec3Rdata } => r.rdata.type === "NSEC3");
    expect(gap.some((n) => covers3(n, missing, ORIGIN))).toBe(false);
    const iterated = await runOf(NSEC3_DEFAULT, "nsec3-iterations");
    expect(iterated.denial).toEqual({ ...NSEC3_DEFAULT, iterations: ITERATIONS_ABOVE_LIMIT });
    expect(iterated.published.filter((r) => r.rdata.type === "NSEC3PARAM").map(presentRr)).toEqual([`${ORIGIN} 3600 IN NSEC3PARAM 1 0 501 -`]);
    const param = (await runOf(NSEC3_DEFAULT, "nsec3param")).published.find((r): r is Rr & { rdata: Nsec3ParamRdata } => r.rdata.type === "NSEC3PARAM")!;
    expect(param.rdata.salt).toEqual(mismatchedSalt(new Uint8Array(0)));
    expect(presentRr(param)).toBe(`${ORIGIN} 3600 IN NSEC3PARAM 1 0 0 5A`);
  });

  it("answers from the chain its NSEC3PARAM names, and sends no NSEC3 when none has its parameters", async () => {
    const run = await runOf(NSEC3_DEFAULT, "nsec3param");
    const nx = respond(run.published, ORIGIN, `missing.${ORIGIN}`, "A");
    expect(nx.rcode).toBe("NXDOMAIN");
    expect(nx.authority.map((r) => r.rdata.type)).toEqual(["SOA", "RRSIG"]);
  });
});

describe("the denial a break needs", () => {
  it("signs a break of NSEC with NSEC and one of NSEC3 with NSEC3, at RFC 9276's defaults, and leaves the others as they are", () => {
    const salted: Denial = { kind: "nsec3", iterations: 0, salt: Uint8Array.of(1), optOut: true };
    expect(denialFor("nsec-missing", salted)).toBe(NSEC);
    expect(denialFor("nsec3-gap", NSEC)).toBe(NSEC3_DEFAULT);
    expect(denialFor("nsec3-gap", salted)).toBe(salted);
    expect(denialFor("rrsig-byte", salted)).toBe(salted);
    expect(denialFor(null, NSEC)).toBe(NSEC);
    expect(DNSSEC_TAMPERS.filter((t) => t.denial).map((t) => [t.id, t.denial])).toEqual([["nsec-missing", "nsec"], ["nsec3-hash", "nsec3"],
      ["nsec3-gap", "nsec3"], ["nsec3-iterations", "nsec3"], ["nsec3param", "nsec3"]]);
    expect(DNSSEC_TAMPERS.find((t) => t.id === "nsec3-iterations")!.label).toContain(`${ITERATIONS_ABOVE_LIMIT} iterations`);
  });
});

describe("NSEC3 coverage", () => {
  const n3 = (own: Uint8Array, next: Uint8Array): Rr & { rdata: Nsec3Rdata } => ({ owner: `${toBase32Hex(own)}.${ORIGIN}`, ttl: 3600,
    rdata: { type: "NSEC3", hashAlgorithm: 1, flags: 0, iterations: 0, salt: new Uint8Array(0), next, types: [] } });
  const h = (b: number) => Uint8Array.from({ length: 20 }, (_, i) => (i === 0 ? b : 0));

  it("covers a hash between its own and its next, wraps at the last of the chain, and matches only its own", () => {
    expect(covers3(n3(h(0x10), h(0x20)), h(0x18), ORIGIN)).toBe(true);
    expect(covers3(n3(h(0x10), h(0x20)), h(0x10), ORIGIN)).toBe(false);
    expect(covers3(n3(h(0x10), h(0x20)), h(0x20), ORIGIN)).toBe(false);
    expect(covers3(n3(h(0xf0), h(0x10)), h(0xf8), ORIGIN)).toBe(true);
    expect(covers3(n3(h(0xf0), h(0x10)), h(0x08), ORIGIN)).toBe(true);
    expect(covers3(n3(h(0xf0), h(0x10)), h(0x80), ORIGIN)).toBe(false);
    // A chain of one NSEC3 covers every hash but its own.
    expect(covers3(n3(h(0x10), h(0x10)), h(0x80), ORIGIN)).toBe(true);
    expect(matches3(n3(h(0x10), h(0x20)), h(0x10), ORIGIN)).toBe(true);
    expect(matches3(n3(h(0x10), h(0x20)), h(0x10), "example.")).toBe(false);
  });
});

describe("the sizes with NSEC3", () => {
  it("are the NSEC table's but for the two negative answers, which carry NSEC3 records instead", () => {
    const nsec = sizeTable(NSEC);
    const nsec3 = sizeTable(NSEC3_DEFAULT);
    expect(nsec).toEqual(SIZE_TABLE);
    nsec3.forEach((s, i) => {
      expect([s.algorithm, s.dnskey, s.rrsig, s.responses.dnskeys, s.responses.answer])
        .toEqual([nsec[i].algorithm, nsec[i].dnskey, nsec[i].rrsig, nsec[i].responses.dnskeys, nsec[i].responses.answer]);
    });
    expect(nsec3.map((s) => [s.algorithm, s.responses.nxdomain, s.responses.nodata])).toEqual([[8, 1533, 772], [13, 765, 388], [15, 765, 388],
      [18, 10189, 5100]]);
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

it("the NSEC3PARAM break runs with a salt of 255 octets, the longest the page takes", () => {
  const random = seeded("a salt of 255 octets");
  const keys = atOnce(makeKeys(15, random));
  const run = atOnce(runDnssec({ keys, now: 1_790_000_000, random, tamper: "nsec3param",
    denial: { kind: "nsec3", iterations: 0, salt: new Uint8Array(255).fill(0xab), optOut: false } }));
  expect(run.validation.firstFailure).toBeTruthy();
});
