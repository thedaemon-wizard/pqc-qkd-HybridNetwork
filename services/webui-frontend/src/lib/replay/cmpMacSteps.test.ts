/**
 * The steps /ca replays for its MAC-protected CMP exchange, from the run's record: a finished exchange goes secret,
 * key, ir, its checks, the certificate issued, ip, its checks, certConf, its checks, publication, pkiconf, its
 * checks; the shared secret is lit at both parties from the first step, the private key at the end entity alone, the
 * root as a trust anchor at the end entity only once its checks of ip pass, and publication at the CA alone; and each
 * way of breaking the exchange ends where `CMP_MAC_TAMPERS` says, lighting nothing the run did not reach.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { CMP_MAC_TAMPERS, runCmpMac } from "../pki/cmpMac";
import { makeMlDsaHierarchy } from "../pki/hierarchy";
import { CMP_MAC_CI, CMP_MAC_LANES, CMP_MAC_ROWS, cmpMacSteps } from "./cmpMacSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], new Date(Date.UTC(2026, 11, 13, 12)), seeded("cmp mac steps"));
const at = new Date(h.madeAt.getTime() + 60_000);
const lit = (steps: ReturnType<typeof cmpMacSteps>) => steps.flatMap((s) => s.lights);
const shape = (steps: ReturnType<typeof cmpMacSteps>) => steps.map((s) => (s.message ? `${s.message.name} ${s.message.from} -> ${s.message.to}` : s.label)
  .replace(/^✓ \d+ checks$/, "✓ n checks"));

describe("a finished exchange", () => {
  it("replays the secret, the key, each message and its recipient's checks, and the publication, in the order the run made them", async () => {
    const steps = cmpMacSteps(await runCmpMac(h, seeded("cmp mac steps/good"), at));
    expect(shape(steps)).toEqual([
      "secret, out of band", "ML-DSA-65 key pair", "ir end entity -> issuing CA", "✓ n checks", "certificate issued",
      "ip issuing CA -> end entity", "✓ n checks", "certConf end entity -> issuing CA", "✓ n checks", "published",
      "pkiconf issuing CA -> end entity", "✓ n checks",
    ]);
    expect(lit(steps)).toEqual(["secret:end entity", "secret:issuing CA", "key:end entity", "certificate:issuing CA",
      "certificate:end entity", "anchor:end entity", "published:issuing CA"]);
    expect(steps.some((s) => s.failure || s.check?.ok === false)).toBe(false);
    expect(steps[0].text).toMatch(/published lab values. The end entity holds no certificate and no trust anchor/);
  });

  it("lights only cells the figure draws, and never the CA's private key, a trust anchor at the CA or the end entity's publication", async () => {
    const steps = cmpMacSteps(await runCmpMac(h, seeded("cmp mac steps/cells"), at, undefined, { set: "ML-DSA-44" }));
    const cells = new Set(CMP_MAC_ROWS.flatMap((r) => CMP_MAC_LANES.map((l) => `${r.id}:${l.id}`)));
    for (const id of lit(steps)) expect(cells.has(id), id).toBe(true);
    for (const never of ["key:issuing CA", "anchor:issuing CA", "published:end entity"]) expect(lit(steps)).not.toContain(never);
    expect(steps[1].label).toBe("ML-DSA-44 key pair");
  });

  it("names, in its CI box, the rows that hold the same code elsewhere, each line short enough for the figure", () => {
    expect(CMP_MAC_CI.lines.join(" ")).toMatch(/4\.4h\.100.*4\.4h\.102.*4\.4h\.103/);
    for (const line of CMP_MAC_CI.lines) expect(line.length, line).toBeLessThanOrEqual(38);
  });
});

describe.each(CMP_MAC_TAMPERS.map((t) => [t.id, t] as const))("broken: %s", (id, t) => {
  it("ends where it says, stopped by the party that must stop, unpublished, the root never trusted", async () => {
    const steps = cmpMacSteps(await runCmpMac(h, seeded(`cmp mac steps/${id}`), at, id));
    const failures = steps.filter((s) => s.failure);
    expect(failures[0].failure).toMatchObject({ message: t.on, by: t.stops });
    const first = steps.findIndex((s) => s.failure);
    // After the CA refuses a request: its signed error and the end entity's reading of it, or, for a broken proof of
    // possession, an ip that rejects, which stops the end entity. After a broken ip, nothing.
    const after = shape(steps.slice(first + 1));
    if (t.on === "ip") expect(after).toEqual([]);
    else if (id === "pop") expect(after).toEqual(["ip issuing CA -> end entity", "✕ rejected"]);
    else expect(after).toEqual(["error issuing CA -> end entity", "✓ n checks"]);
    expect(failures).toHaveLength(id === "pop" ? 2 : 1);
    expect(lit(steps)).not.toContain("published:issuing CA");
    expect(lit(steps)).not.toContain("anchor:end entity");
    expect(lit(steps)).not.toContain("certificate:end entity");
    if (t.on === "ir") expect(lit(steps)).not.toContain("certificate:issuing CA");
  });
});
