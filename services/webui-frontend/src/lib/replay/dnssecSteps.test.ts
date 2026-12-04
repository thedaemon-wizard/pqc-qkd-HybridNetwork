/**
 * The steps `/dnssec` replays, read from the run's own record (checklist row 4.4j.3): a zone the validator finds secure
 * replays the zone's keys and signing, the DS, then each question with its answer's octets and the checks the page's
 * table makes, lighting the zone's cells where it signs and the validator's only where its check passed; a break of the
 * DS ends at the DNSKEY RRset; a break of the zone fails its own check and the replay goes on to the end. A zone signed
 * with NSEC3 replays its chain of hashes and the checks of RFC 5155 section 8, and an NXDOMAIN an Opt-Out NSEC3 leaves
 * insecure lights no cell of the validator (checklist row 4.4j.8).
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { atOnce } from "../dnssec/algorithms";
import { DNSSEC_TAMPERS, runDnssec, type DnssecTamperId } from "../dnssec/lab";
import { EDNS_PAYLOAD } from "../dnssec/message";
import { STEP } from "../dnssec/validate";
import { makeKeys, NSEC3_DEFAULT, type Denial } from "../dnssec/zone";
import { DNSSEC_LANES, DNSSEC_ROWS, dnssecSteps, RESPONSE_NAME, RESPONSE_NAME_NSEC3 } from "./dnssecSteps";

const seeded = (label: string) => {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
};
const NOW = Date.UTC(2026, 11, 4, 12) / 1000;
const KEYS18 = atOnce(makeKeys(18, seeded("replay 18")));
const KEYS13 = atOnce(makeKeys(13, seeded("replay 13")));
const runOf = (tamper: DnssecTamperId | null = null, keys = KEYS18, denial?: Denial) =>
  atOnce(runDnssec({ keys, now: NOW, tamper, random: seeded(`replay ${tamper}`), denial }));
const said = (steps: ReturnType<typeof dnssecSteps>) => steps.map((s) => s.message?.name ?? s.label);
const litBy = (steps: ReturnType<typeof dnssecSteps>) => steps.flatMap((s) => s.lights);

describe("a zone the validator finds secure", () => {
  const run = runOf();
  const steps = dnssecSteps(run);

  it("replays the keys, the signing, the DS, and each question, its answer and its checks, in that order", () => {
    expect(said(steps)).toEqual([
      "KSK and ZSK", "KSK signs DNSKEY RRset", "ZSK signs the data", "NSEC chain, signed", "DS, the trust anchor",
      "lab.example. DNSKEY?", RESPONSE_NAME.dnskeys, "✓ DS matches a DNSKEY", "✓ DNSKEY RRset's RRSIG",
      "www A?", RESPONSE_NAME.answer, "✓ A RRset's RRSIG",
      "missing A?", RESPONSE_NAME.nxdomain, "✓ NSEC: no such name", "✓ NSEC: no wildcard",
      "www MX?", RESPONSE_NAME.nodata, "✓ NSEC: no MX at www",
    ]);
  });

  it("says each answer's octets as the run computed them, and where they are over 1232", () => {
    const detail = (name: string) => steps.find((s) => s.message?.name === name)!.message!.detail;
    const v = run.validation.sizes;
    expect(detail(RESPONSE_NAME.dnskeys)).toBe(`${v.dnskeys.toLocaleString("en-US")} B, over ${EDNS_PAYLOAD}`);
    expect(detail(RESPONSE_NAME.answer)).toBe(`${v.answer.toLocaleString("en-US")} B, over ${EDNS_PAYLOAD}`);
    const ecdsa = dnssecSteps(runOf(null, KEYS13));
    expect(ecdsa.find((s) => s.message?.name === RESPONSE_NAME.answer)!.message!.detail).toBe("167 B");
  });

  it("lights the zone's cells as it signs, and the validator's as each check passes", () => {
    expect(litBy(steps)).toEqual(["dnskeys:zone", "answer:zone", "nxdomain:zone", "nodata:zone", "dnskeys:validator", "answer:validator",
      "nxdomain:validator", "nodata:validator"]);
    const cells = new Set(DNSSEC_ROWS.flatMap((r) => DNSSEC_LANES.map((l) => `${r.id}:${l.id}`)));
    for (const c of litBy(steps)) expect(cells.has(c), c).toBe(true);
    expect(steps.filter((s) => s.failure || (s.check && !s.check.ok))).toEqual([]);
  });

  it("names each check as the page's table does", () => {
    expect(steps.filter((s) => s.check).map((s) => s.check!.name)).toEqual([STEP.ds, STEP.dnskeySig, STEP.answerSig, STEP.nxName,
      STEP.nxWildcard, STEP.nodataType]);
  });
});

describe.each(DNSSEC_TAMPERS.map((t) => [t.id, t.refusedAt] as const))("a zone broken by %s", (tamper, refusedAt) => {
  const steps = dnssecSteps(runOf(tamper));
  const failed = steps.filter((s) => s.check && !s.check.ok).map((s) => s.check!.name);

  it(`fails its check at ${refusedAt}, and lights no cell of the validator for that answer`, () => {
    expect(failed[0]).toBe(refusedAt);
    if (tamper === "ds-digest" || tamper === "ds-algorithm") {
      // The chain stops at the DNSKEY RRset: nothing is asked after it.
      expect(said(steps).slice(-3)).toEqual([RESPONSE_NAME.dnskeys, "✗ DS matches a DNSKEY", "✕ bogus"]);
      expect(steps[steps.length - 1].failure).toMatchObject({ message: RESPONSE_NAME.dnskeys, by: "validator", alert: "bogus" });
      expect(litBy(steps).filter((c) => c.endsWith(":validator"))).toEqual([]);
    } else {
      expect(steps.filter((s) => s.failure)).toEqual([]);
      // A break of NSEC3 signs the zone with NSEC3, and the figure draws NSEC3's checks.
      expect(said(steps)[said(steps).length - 1]).toMatch(tamper.startsWith("nsec3") ? /NSEC3: no MX at www$/ : /NSEC: no MX at www$/);
      const unlit: Record<string, string[]> = { "nsec-missing": ["nxdomain:validator"], "nsec3-hash": ["nodata:validator"],
        "nsec3-gap": ["nxdomain:validator"], "nsec3-iterations": ["nxdomain:validator", "nodata:validator"],
        "nsec3param": ["nxdomain:validator", "nodata:validator"] };
      for (const cell of unlit[tamper] ?? ["answer:validator"]) expect(litBy(steps)).not.toContain(cell);
    }
  });
});

describe("a zone signed with NSEC3", () => {
  const steps = dnssecSteps(runOf(null, KEYS18, NSEC3_DEFAULT));

  it("replays its chain of hashes and the checks of RFC 5155 section 8, in the order the page's table has them", () => {
    expect(said(steps)).toEqual([
      "KSK and ZSK", "KSK signs DNSKEY RRset", "ZSK signs the data", "NSEC3 chain, signed", "DS, the trust anchor",
      "lab.example. DNSKEY?", RESPONSE_NAME_NSEC3.dnskeys, "✓ DS matches a DNSKEY", "✓ DNSKEY RRset's RRSIG",
      "www A?", RESPONSE_NAME_NSEC3.answer, "✓ A RRset's RRSIG",
      "missing A?", "NXDOMAIN, NSEC3", "✓ NSEC3: closest encloser", "✓ NSEC3: no such name", "✓ NSEC3: no wildcard",
      "www MX?", "No data, NSEC3", "✓ NSEC3: no MX at www",
    ]);
    expect(steps.find((s) => s.label === "NSEC3 chain, signed")!.text).toMatch(/^The zone hashes each of its names with SHA-1, salt - and 0 iterations \(RFC 5155 section 5\)/);
    expect(steps.filter((s) => s.check).map((s) => s.check!.name)).toEqual([STEP.ds, STEP.dnskeySig, STEP.answerSig, STEP.nx3Encloser,
      STEP.nx3Name, STEP.nx3Wildcard, STEP.nodata3Type]);
  });

  it("lights the validator's cells as each check passes, all four for a zone it finds secure", () => {
    expect(litBy(steps)).toEqual(["dnskeys:zone", "answer:zone", "nxdomain:zone", "nodata:zone", "dnskeys:validator", "answer:validator",
      "nxdomain:validator", "nodata:validator"]);
  });

  it("leaves the NXDOMAIN's cell dark where an Opt-Out NSEC3 makes it insecure, though every check passes", () => {
    const optOut = dnssecSteps(runOf(null, KEYS18, { ...NSEC3_DEFAULT, optOut: true } as Denial));
    expect(optOut.filter((s) => s.check && !s.check.ok)).toEqual([]);
    expect(litBy(optOut)).not.toContain("nxdomain:validator");
    expect(litBy(optOut)).toContain("nodata:validator");
    expect(optOut.find((s) => s.label === "NSEC3 chain, signed")!.text).toContain("and carrying the Opt-Out flag");
    expect(optOut.find((s) => s.check?.name === STEP.nx3Name)!.text).toContain("the NXDOMAIN is insecure, not secure");
  });
});
