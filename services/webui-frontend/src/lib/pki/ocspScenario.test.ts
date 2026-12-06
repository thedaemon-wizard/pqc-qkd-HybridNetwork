/**
 * `/ca`'s OCSP exchange on its hierarchy (lib/pki/ocspScenario.ts, checklist row 4.4h.79): asked about the end entity,
 * the issuing CA and its delegate each answer with the status the issuing CA's CRL gives, every check passing; and each
 * way of breaking it fails the check it names first.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { COMPOSITE_DEFAULT, makeHierarchy, makeMlDsaHierarchy } from "./hierarchy";
import { readOid } from "./der";
import { OCSP_CHECK, RESPONSE_STATUS } from "./ocsp";
import { OCSP_SIGNERS, OCSP_TAMPERS, runOcsp } from "./ocspScenario";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`ocsp scenario/${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 11, 6, 12));
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("hierarchy"));
const LATER = new Date(h.madeAt.getTime() + 60_000);
const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

describe("an exchange about the end entity", () => {
  it.each(OCSP_SIGNERS.map((s) => [s.id] as const))("signed by %s: every check passes, the certificate good", async (signer) => {
    const r = await runOcsp(h, signer, seeded(signer), LATER);
    expect([failing(r.checks), r.status, RESPONSE_STATUS[r.readResponse.status]]).toEqual([[], { kind: "good" }, "successful"]);
    expect([r.readRequest.nonce?.length, r.readRequest.certIds[0].hashOid]).toEqual([32, "2.16.840.1.101.3.4.2.1"]);
    expect(!!r.delegate).toBe(signer === "delegate");
    expect(r.readResponse.basic!.certs.length).toBe(signer === "delegate" ? 1 : 0);
  });

  it("says revoked when the issuing CA's CRL lists the end entity, with its date and reason", async () => {
    const revoked = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("revoked hierarchy"), "revoked");
    const entry = revoked.crl!.list.revoked.find((e) => e.serial === revoked.tiers[3].cert!.serial)!;
    expect(entry).toBeDefined();
    const r = await runOcsp(revoked, "ca", seeded("revoked"), LATER);
    expect(failing(r.checks)).toEqual([]);
    expect(r.status).toEqual({ kind: "revoked", at: entry.revocationDate, ...(entry.reason === undefined ? {} : { reason: entry.reason }) });
  });
});

describe("each way of breaking it", () => {
  it.each(OCSP_TAMPERS.map((t) => [t.id, t] as const))("%s fails first the check it names", async (id, t) => {
    const r = await runOcsp(h, "ca", seeded(`broken ${id}`), LATER, id);
    expect(failing(r.checks)[0]).toBe(t.check);
    if (t.check === OCSP_CHECK.successful) {
      expect(RESPONSE_STATUS[r.readResponse.status]).toBe(id === "nonce-129" ? "malformedRequest" : "unauthorized");
      expect(r.readResponse.basic).toBeUndefined();
    }
  });

  it("each breakage fails only the checks that follow from it", async () => {
    const expected: Record<string, string[]> = {
      signature: [OCSP_CHECK.signature], nonce: [OCSP_CHECK.nonce], "no-ocsp-signing": [OCSP_CHECK.authorized],
      "other-ca": [OCSP_CHECK.authorized], late: [OCSP_CHECK.thisUpdate, OCSP_CHECK.nextUpdate],
      "nonce-129": [OCSP_CHECK.successful], "other-issuer": [OCSP_CHECK.successful],
    };
    for (const t of OCSP_TAMPERS) {
      const r = await runOcsp(h, "delegate", seeded(`only ${t.id}`), LATER, t.id);
      expect(failing(r.checks), t.id).toEqual(expected[t.id]);
    }
  });
});

describe("on /ca's default hierarchy, whose issuing CA is a composite (RFC 10073)", () => {
  it("the CA signs with id-MLDSA65-ECDSA-P384-SHA512 and every check passes; a changed signature byte is caught", async () => {
    const composite = await makeHierarchy(COMPOSITE_DEFAULT, AT, seeded("composite hierarchy"));
    const r = await runOcsp(composite, "ca", seeded("composite"), LATER);
    expect([failing(r.checks), r.status]).toEqual([[], { kind: "good" }]);
    expect(readOid(r.readResponse.basic!.outerAlgorithm.children[0])).toBe(composite.tiers[2].party.alg.oid);
    expect(composite.tiers[2].party.alg.name).toBe("id-MLDSA65-ECDSA-P384-SHA512");
    const broken = await runOcsp(composite, "ca", seeded("composite broken"), LATER, "signature");
    expect(failing(broken.checks)).toEqual([OCSP_CHECK.signature]);
    // The delegate signs with ML-DSA-65 whatever the CA's algorithm.
    const delegated = await runOcsp(composite, "delegate", seeded("composite delegate"), LATER);
    expect(failing(delegated.checks)).toEqual([]);
    expect(readOid(delegated.readResponse.basic!.outerAlgorithm.children[0])).toBe("2.16.840.1.101.3.4.3.18");
  });
});
