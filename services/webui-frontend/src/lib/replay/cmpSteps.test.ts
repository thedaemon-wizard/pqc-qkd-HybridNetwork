/**
 * The steps `/ca` replays for a CMP exchange, from the run's record: a finished exchange
 * goes key, cr, its checks, the certificate issued, cp, its checks, certConf, its checks,
 * publication, pkiconf, its checks; the private key is lit at the end entity alone and
 * publication at the CA alone; and each way of breaking the exchange ends at the message
 * `CMP_TAMPERS` names, stopped by the party it names, lighting nothing the run did not reach;
 * a request in cmp2000 is then answered by the CA's error, which the end entity checks.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { CMP_TAMPERS, runCmp } from "../pki/cmp";
import { makeMlDsaHierarchy } from "../pki/hierarchy";
import { ML_KEM_BY_NAME } from "../pki/mlkemKeys";
import { CMP_LANES, CMP_ROWS, cmpSteps } from "./cmpSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(Date.UTC(2026, 10, 30, 12)), seeded("cmp steps"));
const at = new Date(h.madeAt.getTime() + 60_000);
const lit = (steps: ReturnType<typeof cmpSteps>) => steps.flatMap((s) => s.lights);

describe("a finished exchange", () => {
  it("replays the key, each message and its recipient's checks, and the publication, in the order the run made them", async () => {
    const steps = cmpSteps(await runCmp(h, ML_KEM_BY_NAME["ML-KEM-768"], seeded("cmp steps/good"), at));
    expect(steps.map((s) => s.message?.name ?? s.label.replace(/^✓ \d+ checks$/, "✓ n checks"))).toEqual([
      "ML-KEM-768 key pair", "cr", "✓ n checks", "certificate issued", "cp", "✓ n checks", "certConf", "✓ n checks",
      "published", "pkiconf", "✓ n checks",
    ]);
    expect(steps.filter((s) => s.message).map((s) => [s.message!.from, s.message!.to]))
      .toEqual([["end entity", "issuing CA"], ["issuing CA", "end entity"], ["end entity", "issuing CA"], ["issuing CA", "end entity"]]);
    expect(lit(steps)).toEqual(["key:end entity", "certificate:issuing CA", "certificate:end entity", "pop:end entity",
      "pop:issuing CA", "published:issuing CA"]);
    expect(steps.some((s) => s.failure || s.check?.ok === false)).toBe(false);
  });

  it("lights only cells the figure draws, and never the CA's private key or the end entity's publication", async () => {
    const steps = cmpSteps(await runCmp(h, ML_KEM_BY_NAME["ML-KEM-512"], seeded("cmp steps/cells"), at));
    const cells = new Set(CMP_ROWS.flatMap((r) => CMP_LANES.map((l) => `${r.id}:${l.id}`)));
    for (const id of lit(steps)) expect(cells.has(id), id).toBe(true);
    expect(lit(steps)).not.toContain("key:issuing CA");
    expect(lit(steps)).not.toContain("published:end entity");
  });
});

describe.each(CMP_TAMPERS.map((t) => [t.id, t] as const))("broken: %s", (id, t) => {
  it("ends at the message it breaks, stopped by the party that must stop, unpublished", async () => {
    const steps = cmpSteps(await runCmp(h, ML_KEM_BY_NAME["ML-KEM-1024"], seeded(`cmp steps/${id}`), at, id));
    const failed = steps.findIndex((s) => s.failure);
    expect(steps[failed].failure).toMatchObject({ message: t.on, by: t.stops });
    expect(steps.filter((s) => s.failure)).toHaveLength(1);
    // After the stop, nothing; or, for a request in a version the CA does not support, its error and the end entity's checks.
    expect(steps.slice(failed + 1).map((s) => (s.message ? `${s.message.name} ${s.message.from} -> ${s.message.to}` : s.label)
      .replace(/^✓ \d+ checks$/, "✓ n checks"))).toEqual(id === "version" ? ["error issuing CA -> end entity", "✓ n checks"] : []);
    expect(lit(steps)).not.toContain("published:issuing CA");
    if (t.on !== "certConf") expect(lit(steps)).not.toContain("certificate:end entity");
  });
});
