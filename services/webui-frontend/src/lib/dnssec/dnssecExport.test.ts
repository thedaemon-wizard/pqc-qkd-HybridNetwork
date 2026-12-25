/**
 * What the DNSSEC lab's code makes, written out for other implementations to check in the CI job dnssec (checklist
 * rows 4.4j.5, 4.4j.6 and 4.4j.9): for each of the four algorithms, the zone lab.example. signed and the DS of its KSK,
 * and the zone or the DS broken each way lab.ts breaks them, as zone files and DS lines; with cases.tsv, which says for
 * each the step the page's validator refused it at (or "secure"), the validator's time, the octets of the four
 * responses it computed, the denial of existence, the NSEC3 chain's parameters and the four verdicts. Skipped unless
 * DNSSEC_EXPORT_DIR is set.
 *
 * Each algorithm's zones: with NSEC, good and broken each way that is not a break of NSEC3 (8, as the job has read since
 * 2026-12-04, their names unchanged); with NSEC3, good with RFC 9276's parameters, with a salt and with the Opt-Out flag,
 * broken each way that breaks neither denial with RFC 9276's parameters, and broken each of NSEC3's four ways (13). 84
 * zones in all. Each publishes the two SSHFP records the page's zone does (sshfp.ts), of host keys made for the run, so
 * that every tool that checks a whole zone checks the RRSIG over them and their place in the denial of existence.
 *
 * The times are fixed so that a tool that reads the clock rather than being told the time agrees for years: the
 * zone's signatures are valid from 2026-12-01 to 2036-12-01, the validator's time is 2026-12-04, the "expired" A
 * RRset's RRSIG was valid in October 2026 and the "not yet valid" one is valid in January 2037. Every time is before
 * 2038: ldns 1.9.2, built as the job builds it, took an RRSIG whose inception was in 2050 for an expired one (its time
 * checks are in 32-bit signed arithmetic). The keys are made here from fresh random bytes, for this run only; nothing
 * else uses them, and no private key is written.
 */
import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ALGORITHM_NUMBERS, ALGORITHMS } from "./algorithms";
import { DNSSEC_TAMPERS, runDnssec, type DnssecTamperId, type DnssecTimes } from "./lab";
import { HOST_KEY_NAMES, makeHostKey, sshfpOf } from "./sshfp";
import { readSalt, rrsigTime, saltText } from "./wire";
import { dsLine, makeKeys, NSEC, NSEC3_DEFAULT, zoneFile, type Denial } from "./zone";

const DIR = process.env.DNSSEC_EXPORT_DIR;
const random = (n: number) => new Uint8Array(randomBytes(n));
const at = (y: number, m: number, d: number) => Date.UTC(y, m - 1, d) / 1000;

/** The validator's time, and the periods of the zone's signatures and of the two re-dated RRSIGs. */
export const EXPORT_NOW = at(2026, 12, 4);
export const EXPORT_TIMES: DnssecTimes = {
  inception: at(2026, 12, 1), expiration: at(2036, 12, 1),
  expired: [at(2026, 10, 1), at(2026, 11, 1)], notYetValid: [at(2037, 1, 1), at(2037, 2, 1)],
};

/** The NSEC3 zones that are good: RFC 9276's parameters, a salt (which it says SHOULD NOT be used), the Opt-Out flag. */
const NSEC3_GOOD: [string, Denial][] = [
  ["nsec3-good", NSEC3_DEFAULT],
  ["nsec3-salt", { ...NSEC3_DEFAULT, salt: readSalt("AABBCCDD") } as Denial],
  ["nsec3-optout", { ...NSEC3_DEFAULT, optOut: true } as Denial],
];

/** Each case: its name, its denial of existence and the break on it. */
function cases(algorithm: number): [string, Denial, DnssecTamperId | null][] {
  const either = DNSSEC_TAMPERS.filter((t) => !t.denial).map((t) => t.id);
  return [
    [`${algorithm}-good`, NSEC, null],
    ...DNSSEC_TAMPERS.filter((t) => t.denial !== "nsec3").map((t): [string, Denial, DnssecTamperId] => [`${algorithm}-${t.id}`, NSEC, t.id]),
    ...NSEC3_GOOD.map(([name, d]): [string, Denial, null] => [`${algorithm}-${name}`, d, null]),
    ...either.map((t): [string, Denial, DnssecTamperId] => [`${algorithm}-nsec3-${t}`, NSEC3_DEFAULT, t]),
    ...DNSSEC_TAMPERS.filter((t) => t.denial === "nsec3").map((t): [string, Denial, DnssecTamperId] => [`${algorithm}-${t.id}`, NSEC3_DEFAULT, t.id]),
  ];
}

describe.skipIf(!DIR)("the DNSSEC lab's zones, written for dnspython, BIND, ldns, jdnssec-tools and miekg/dns", () => {
  it("writes each algorithm's zones and DS, NSEC and NSEC3, good and broken, with what the page's validator said of each", async () => {
    const out = join(DIR!, "dnssec");
    mkdirSync(out, { recursive: true });
    const rows = [["case", "algorithm", "tamper", "page", "now", "dnskeys", "answer", "nxdomain", "nodata", "denial", "nsec3", "verdicts"]
      .join("\t")];
    const sshfp = HOST_KEY_NAMES.map((n) => sshfpOf(makeHostKey(n, random)));
    for (const algorithm of ALGORITHM_NUMBERS) {
      const keys = await makeKeys(algorithm, random);
      for (const [id, denial, tamper] of cases(algorithm)) {
        const run = await runDnssec({ keys, now: EXPORT_NOW, times: EXPORT_TIMES, tamper, random, denial, sshfp });
        const v = run.validation;
        const expected = tamper ? DNSSEC_TAMPERS.find((t) => t.id === tamper)!.refusedAt : undefined;
        expect(v.firstFailure, id).toBe(expected);
        const a = ALGORITHMS[algorithm];
        const d = run.denial;
        const said = d.kind === "nsec3" ? `NSEC3 (${d.iterations} iterations, salt ${saltText(d.salt)}${d.optOut ? ", Opt-Out" : ""})` : "NSEC";
        writeFileSync(join(out, `${id}.zone`), zoneFile(run.published,
          `${run.origin} signed by the DNSSEC lab with algorithm ${algorithm} (${a.mnemonic}, ${a.specification}) and ${said}`
          + `${tamper ? `, broken: ${DNSSEC_TAMPERS.find((t) => t.id === tamper)!.label}` : ""}\nA model zone for a test; no server serves it.`));
        writeFileSync(join(out, `${id}.ds`), `${dsLine(run.origin, run.anchor)}\n`);
        const chain = d.kind === "nsec3" ? `1 ${d.optOut ? 1 : 0} ${d.iterations} ${saltText(d.salt)}` : "-";
        rows.push([id, algorithm, tamper ?? "good", v.firstFailure ?? "secure", rrsigTime(EXPORT_NOW), v.sizes.dnskeys, v.sizes.answer,
          v.sizes.nxdomain, v.sizes.nodata, d.kind, chain, [v.verdicts.dnskeys, v.verdicts.answer, v.verdicts.nxdomain, v.verdicts.nodata]
            .join(" ")].join("\t"));
      }
    }
    writeFileSync(join(out, "cases.tsv"), `${rows.join("\n")}\n`);
    expect(rows).toHaveLength(1 + 4 * (8 + 13));
  });
});
