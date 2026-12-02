/**
 * The three-tier CA of /ca: requests (PKCS#10, RFC 2986) signed with ML-DSA or a
 * composite, the hierarchy made from them, and its path checked as RFC 5280 section
 * 6.1 processes one; each way of breaking it fails the one check it names.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ALGORITHMS, mlDsaParty, party } from "./build";
import { checkRequest, makeRequest, makeRequestNow, readRequest } from "./csr";
import { decode, hex } from "./der";
import {
  checkPath, COMPOSITE_DEFAULT, expectedHierarchyFailure, HIERARCHY_TAMPERS, makeHierarchy, makeMlDsaHierarchy, PATH_LEN, TIERS,
  VALIDITY_DAYS,
  type Hierarchy,
} from "./hierarchy";
import { basicConstraints, keyUsage, nameText } from "./x509";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 10, 29, 12));
const LATER = new Date(AT.getTime() + 86_400_000);
const failing = (h: Hierarchy) => checkPath(h, LATER).flatMap((r) =>
  [...r.request, ...r.checks].filter((c) => !c.ok).map((c) => `${r.tier}: ${c.name}`));

describe("a PKCS#10 request", () => {
  it("of ML-DSA alone reads back, passes every check, and its signature is over the CertificationRequestInfo", () => {
    const p = mlDsaParty("ML-DSA-65", "Lab subject", seeded("req"));
    const der = makeRequestNow(p);
    const req = readRequest(der);
    expect(req.version).toBe(0);
    expect(nameText(req.subject)).toBe("O=PQC-QKD Hybrid PoC lab, CN=Lab subject");
    expect(hex(req.publicKey)).toBe(hex(p.publicKey));
    expect(req.outerAlgorithm.children.length).toBe(1); // parameters absent
    expect(decode(req.tbs).children[3].tag).toBe(0xa0);
    expect(checkRequest(req).filter((c) => !c.ok)).toEqual([]);
  });

  it("is refused when its signature, its algorithm or its key is not its own", () => {
    const p = mlDsaParty("ML-DSA-44", "Lab subject", seeded("req2"));
    const der = makeRequestNow(p);
    const flipped = der.slice();
    flipped[flipped.length - 10] ^= 0x01;
    expect(checkRequest(readRequest(flipped)).filter((c) => !c.ok).map((c) => c.name))
      .toEqual(["signature verifies over the CertificationRequestInfo"]);
    // Another subject's key in the info, with the original signature: proof of possession fails.
    const other = mlDsaParty("ML-DSA-44", "Lab subject", seeded("other"));
    const swapped = makeRequestNow({ ...p, publicKey: other.publicKey });
    expect(checkRequest(readRequest(swapped)).filter((c) => !c.ok).map((c) => c.name))
      .toEqual(["signature verifies over the CertificationRequestInfo"]);
  });

  it.each(ALGORITHMS.filter((a) => a.kind === "composite").map((a) => [a.name] as const))(
    "of %s passes every check, each half of its signature over M'", async (algName) => {
      const p = await party(algName, "Lab subject", seeded(`req ${algName}`));
      const checks = checkRequest(readRequest(await makeRequest(p)));
      expect(checks.filter((c) => !c.ok)).toEqual([]);
      expect(checks.map((c) => c.name)).toEqual(expect.arrayContaining(["ML-DSA part verifies over M'", "traditional part verifies over M'"]));
    }, 30_000);
});

describe("the hierarchy, ML-DSA alone", () => {
  const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("tiers"));

  it("issues every tier from its request, and every check passes", () => {
    expect(h.tiers.map((t) => !!t.cert)).toEqual([true, true, true, true]);
    expect(failing(h)).toEqual([]);
  });

  it("carries the constraints and usages of each tier, and nests the validities", () => {
    const [root, inter, issuing, leaf] = h.tiers.map((t) => t.cert!);
    expect([basicConstraints(root), basicConstraints(inter), basicConstraints(issuing), basicConstraints(leaf)])
      .toEqual([{ cA: true }, { cA: true, pathLen: PATH_LEN.intermediate }, { cA: true, pathLen: PATH_LEN.issuing }, { cA: false }]);
    expect(keyUsage(issuing)).toEqual(["digitalSignature", "keyCertSign", "cRLSign"]);
    expect(keyUsage(leaf)).toEqual(["digitalSignature"]);
    const days = (c: typeof root) => Math.round((c.notAfter.getTime() - h.madeAt.getTime()) / 86_400_000);
    expect([days(root), days(inter), days(issuing), days(leaf)]).toEqual(TIERS.map((t) => VALIDITY_DAYS[t]));
    expect(nameText(leaf.issuer)).toBe(nameText(issuing.subject));
  });

  it("is the same made asynchronously from the same random bytes", async () => {
    const a = await makeHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("same"));
    const b = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("same"));
    expect(a.tiers.map((t) => hex(t.cert!.tbs))).toEqual(b.tiers.map((t) => hex(t.cert!.tbs)));
    expect(hex(a.crl!.list.tbs)).toBe(hex(b.crl!.list.tbs));
  });

  it.each(HIERARCHY_TAMPERS.map((t) => [t.id, t] as const))("broken by %s, fails only the check it names, at its tier", (id, t) => {
    const broken = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded(`break ${id}`), id);
    expect(failing(broken)).toEqual(expectedHierarchyFailure(broken, id).map((n) => `${t.tier}: ${n}`));
    if (id === "request-signature") expect(broken.tiers[3].cert).toBeUndefined();
  });
});

describe("the hierarchy with composites", () => {
  it("every one of the 18 composites, at every tier in turn, gives a hierarchy whose every check passes", async () => {
    const composites = ALGORITHMS.filter((a) => a.kind === "composite").map((a) => a.name);
    // Four composites per hierarchy, rotating: over the nine runs each composite sits at two of the tiers
    // (the even-numbered at the root and the issuing CA, the odd at the intermediate and the end entity),
    // so each signs at least one certificate and one request (enterprisePkiExport.test.ts counts them).
    for (let k = 0; k < composites.length; k += 2) {
      const algs = TIERS.map((_, i) => composites[(k + i * 5) % composites.length]);
      const h = await makeHierarchy(algs, AT, seeded(`composites ${k}`));
      expect(failing(h), algs.join(" / ")).toEqual([]);
    }
  }, 180_000);

  it("the page's default, a composite at every tier, passes, and each way of breaking it fails only the checks it names", async () => {
    expect(failing(await makeHierarchy(COMPOSITE_DEFAULT, AT, seeded("default")))).toEqual([]);
    for (const t of HIERARCHY_TAMPERS) {
      const broken = await makeHierarchy(COMPOSITE_DEFAULT, AT, seeded(`default ${t.id}`), t.id);
      expect(failing(broken), t.id).toEqual(expectedHierarchyFailure(broken, t.id).map((n) => `${t.tier}: ${n}`));
    }
  }, 60_000);

  it("broken in its request, a composite end entity fails the traditional half and is not issued", async () => {
    const h = await makeHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "id-MLDSA44-ECDSA-P256-SHA256"], AT, seeded("composite break"),
      "request-signature");
    expect(failing(h)).toEqual(["end entity: traditional part verifies over M'"]);
    expect(h.tiers[3].cert).toBeUndefined();
  }, 30_000);
});
