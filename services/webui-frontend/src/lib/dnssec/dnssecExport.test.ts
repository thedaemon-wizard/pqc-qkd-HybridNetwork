/**
 * What the DNSSEC lab's code makes, written out for other implementations to check in the CI job dnssec (checklist
 * rows 4.4j.5 and 4.4j.6): for each of the four algorithms, the zone lab.example. signed and the DS of its KSK, and
 * the zone or the DS broken each way lab.ts breaks them, as zone files and DS lines; with cases.tsv, which says for
 * each the step the page's validator refused it at (or "secure"), the validator's time and the octets of the four
 * responses it computed. Skipped unless DNSSEC_EXPORT_DIR is set.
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
import { DNSSEC_TAMPERS, runDnssec, type DnssecTimes } from "./lab";
import { rrsigTime } from "./wire";
import { dsLine, makeKeys, zoneFile } from "./zone";

const DIR = process.env.DNSSEC_EXPORT_DIR;
const random = (n: number) => new Uint8Array(randomBytes(n));
const at = (y: number, m: number, d: number) => Date.UTC(y, m - 1, d) / 1000;

/** The validator's time, and the periods of the zone's signatures and of the two re-dated RRSIGs. */
export const EXPORT_NOW = at(2026, 12, 4);
export const EXPORT_TIMES: DnssecTimes = {
  inception: at(2026, 12, 1), expiration: at(2036, 12, 1),
  expired: [at(2026, 10, 1), at(2026, 11, 1)], notYetValid: [at(2037, 1, 1), at(2037, 2, 1)],
};

describe.skipIf(!DIR)("the DNSSEC lab's zones, written for dnspython, BIND, ldns and jdnssec-tools", () => {
  it("writes each algorithm's zone and DS, and each broken one, with what the page's validator said of it", async () => {
    const out = join(DIR!, "dnssec");
    mkdirSync(out, { recursive: true });
    const rows = [["case", "algorithm", "tamper", "page", "now", "dnskeys", "answer", "nxdomain", "nodata"].join("\t")];
    for (const algorithm of ALGORITHM_NUMBERS) {
      const keys = await makeKeys(algorithm, random);
      for (const tamper of [null, ...DNSSEC_TAMPERS.map((t) => t.id)]) {
        const run = await runDnssec({ keys, now: EXPORT_NOW, times: EXPORT_TIMES, tamper, random });
        const v = run.validation;
        const expected = tamper ? DNSSEC_TAMPERS.find((t) => t.id === tamper)!.refusedAt : undefined;
        expect(v.firstFailure, `${algorithm} ${tamper}`).toBe(expected);
        const id = `${algorithm}-${tamper ?? "good"}`;
        const a = ALGORITHMS[algorithm];
        writeFileSync(join(out, `${id}.zone`), zoneFile(run.published,
          `${run.origin} signed by the DNSSEC lab with algorithm ${algorithm} (${a.mnemonic}, ${a.specification})`
          + `${tamper ? `, broken: ${DNSSEC_TAMPERS.find((t) => t.id === tamper)!.label}` : ""}\nA model zone for a test; no server serves it.`));
        writeFileSync(join(out, `${id}.ds`), `${dsLine(run.origin, run.anchor)}\n`);
        rows.push([id, algorithm, tamper ?? "good", v.firstFailure ?? "secure", rrsigTime(EXPORT_NOW), v.sizes.dnskeys, v.sizes.answer,
          v.sizes.nxdomain, v.sizes.nodata].join("\t"));
      }
    }
    writeFileSync(join(out, "cases.tsv"), `${rows.join("\n")}\n`);
    expect(rows).toHaveLength(1 + 4 * 8);
  });
});
