/**
 * The chains /pki makes pass every check, with ML-DSA alone and with each of the
 * 18 composites of RFC 10073 as the root and as the end entity; and each way the
 * page breaks one fails exactly the checks it names, and nothing on the root.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { readRsaPublicKey } from "./composite";
import { decode, fromBase64, readOid } from "./der";
import {
  ALGORITHMS, asn1Rows, authorityKeyId, checkBroken, checkChain, expectedToFail, keyIdentifier, makeChain,
  makeMlDsaChain, SET_NAMES, subjectKeyId, TAMPERS, tamper, type Chain,
} from "./build";
import { CERTIFICATES } from "./vectors/rfc9881AppendixC";

/** A repeatable stand-in for crypto.getRandomValues. */
function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 10, 29, 12));
/** RSA keys come from WebCrypto, which takes a second or more for a 4096-bit one. */
const SLOW_MS = 120_000;
const failed = (reports: ReturnType<typeof checkChain>) =>
  Object.fromEntries(reports.map((r) => [r.which, r.checks.filter((c) => !c.ok).map((c) => c.name)]));

describe.each(SET_NAMES.flatMap((r) => SET_NAMES.map((l) => [r, l] as const)))("a %s root over a %s end entity, made at once", (root, leaf) => {
  const chain = makeMlDsaChain(root, leaf, AT, seeded(`${root}-${leaf}`));

  it("passes every check, at the time it was made", () => {
    expect(failed(checkChain(chain.root.cert, chain.leaf.cert, chain.madeAt))).toEqual({ root: [], "end entity": [] });
  });

  it("uses the parameter sets asked for", () => {
    expect(chain.root.alg.name).toBe(root);
    expect(chain.leaf.alg.name).toBe(leaf);
    expect(chain.leaf.cert.signature.length).toBe(chain.root.alg.set.sigBytes);
    expect(chain.leaf.cert.publicKey.length).toBe(chain.leaf.alg.set.pkBytes);
  });
});

describe("making a chain at once and making it asynchronously", () => {
  it("give the same TBSCertificates from the same random bytes", async () => {
    const now = makeMlDsaChain("ML-DSA-87", "ML-DSA-65", AT, seeded("same"));
    const later = await makeChain("ML-DSA-87", "ML-DSA-65", AT, seeded("same"));
    expect(later.root.cert.tbs).toEqual(now.root.cert.tbs);
    expect(later.leaf.cert.tbs).toEqual(now.leaf.cert.tbs);
  });
});

/** The traditional public key's length where it is fixed (RFC 10073 Appendix A); RSA's is checked by its modulus. */
const TRAD_KEY_BYTES: Record<string, number> = {
  ed25519: 32, ed448: 57, "P-256": 65, "P-384": 97, "P-521": 133, brainpoolP256r1: 65, brainpoolP384r1: 97,
};

// Each algorithm once as the root and once as the end entity: the next one in the list is its end entity.
const PAIRS = ALGORITHMS.map((a, i) => [a.name, ALGORITHMS[(i + 1) % ALGORITHMS.length].name] as const);

describe.each(PAIRS)("a %s root over a %s end entity", (root, leaf) => {
  let chain: Chain;
  beforeAll(async () => {
    chain = await makeChain(root, leaf, AT, seeded(`${root}/${leaf}`));
  }, SLOW_MS);

  it("passes every check, at the time it was made", () => {
    expect(failed(checkChain(chain.root.cert, chain.leaf.cert, chain.madeAt))).toEqual({ root: [], "end entity": [] });
  });

  it("is signed with the root's algorithm and keyed with each one's own", () => {
    expect(readOid(chain.leaf.cert.outerAlgorithm.children[0])).toBe(chain.root.alg.oid);
    expect(chain.root.cert.spkiOid).toBe(chain.root.alg.oid);
    expect(chain.leaf.cert.spkiOid).toBe(chain.leaf.alg.oid);
    const sig = chain.leaf.cert.signature.length;
    if (chain.root.alg.kind === "ml-dsa") expect(sig).toBe(chain.root.alg.set.sigBytes);
    else expect(sig).toBeGreaterThan(chain.root.alg.set.sigBytes);
  });

  it("carries the end entity's key as its ML-DSA part, then its traditional part", () => {
    const a = chain.leaf.alg;
    const pk = chain.leaf.cert.publicKey;
    if (a.kind === "ml-dsa") {
      expect(pk.length).toBe(a.set.pkBytes);
      return;
    }
    const t = a.composite.trad;
    const trad = pk.subarray(a.set.pkBytes);
    if (t.kind === "rsa-pss" || t.kind === "rsa-pkcs1") expect(readRsaPublicKey(trad).bits).toBe(t.bits);
    else expect(trad.length).toBe(TRAD_KEY_BYTES[t.kind === "ecdsa" ? t.curve : t.kind]);
  });
});

describe("the chain's links", () => {
  const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44", AT, seeded("links"));

  it("names keys by RFC 7093 method 1, and links the end entity to the root by them", () => {
    expect(keyIdentifier(chain.root.publicKey)).toEqual(sha256(chain.root.publicKey).subarray(0, 20));
    expect(subjectKeyId(chain.root.cert)).toEqual(keyIdentifier(chain.root.publicKey));
    expect(authorityKeyId(chain.leaf.cert)).toEqual(subjectKeyId(chain.root.cert));
    expect(authorityKeyId(chain.root.cert)).toBeUndefined();
  });

  it("dates the root for a year and the end entity for thirty days, from a minute before", () => {
    expect(chain.root.cert.notBefore.getTime()).toBe(AT.getTime() - 60_000);
    expect(chain.root.cert.notAfter.getTime() - AT.getTime()).toBe(365 * 86_400_000);
    expect(chain.leaf.cert.notAfter.getTime() - AT.getTime()).toBe(30 * 86_400_000);
  });

  it("is DER that reads back whole", () => {
    for (const der of [chain.root.der, chain.leaf.der]) expect(decode(der).raw.length).toBe(der.length);
  });
});

describe("what each way of breaking it is expected to fail, spelled out", () => {
  const SIG = "signature verifies over the TBSCertificate";
  const ML = "ML-DSA part verifies over M'";
  const TRAD = "traditional part verifies over M'";
  const SAME = "signature algorithm is the same inside and outside";
  const AKI = "authority key identifier is the issuer key's";
  const table = (root: "ml-dsa" | "composite", leaf: "ml-dsa" | "composite") =>
    Object.fromEntries(TAMPERS.map((t) => [t.id, t.compositeRoot && root === "ml-dsa" ? null : [...t.expect(root, leaf)]]));

  it("for ML-DSA alone", () => {
    expect(table("ml-dsa", "ml-dsa")).toEqual({
      tbs: [SIG], signature: [SIG], traditional: null, mix: [SIG], "strip-ml-dsa": null, "strip-traditional": null,
      "other-key": [SIG, AKI],
      expired: ["valid at the time asked"], algorithm: [SAME, "signature has its parameter set's length", SIG],
      usage: ["key usage allowed for an ML-DSA key"],
    });
  });

  it("for a composite root over a composite end entity", () => {
    expect(table("composite", "composite")).toEqual({
      tbs: [ML, TRAD], signature: [ML], traditional: [TRAD], mix: [ML], "strip-ml-dsa": [SAME, SIG, AKI],
      "strip-traditional": [SAME, SIG, AKI], "other-key": [ML, TRAD, AKI],
      expired: ["valid at the time asked"], algorithm: [SAME, ML, TRAD], usage: ["key usage allowed for a composite ML-DSA key"],
    });
  });
});

/**
 * ML-DSA alone, and a composite root of each traditional kind: ECDSA over EdDSA, RSA-PSS and RSA PKCS #1 v1.5
 * (through WebCrypto) over ML-DSA, and Ed448 over ECDSA on a brainpool curve.
 */
const BREAKABLE = [
  ["ML-DSA-65", "ML-DSA-44"],
  ["id-MLDSA65-ECDSA-P256-SHA512", "id-MLDSA44-Ed25519-SHA512"],
  ["id-MLDSA44-RSA2048-PSS-SHA256", "ML-DSA-44"],
  ["id-MLDSA65-RSA3072-PKCS15-SHA512", "ML-DSA-87"],
  ["id-MLDSA87-Ed448-SHAKE256", "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512"],
] as const;

describe.each(BREAKABLE)("breaking the end entity of a %s root over a %s one", (root, leaf) => {
  let chain: Chain;
  beforeAll(async () => {
    chain = await makeChain(root, leaf, AT, seeded(`tamper ${root}`));
  }, SLOW_MS);

  it.each(TAMPERS.map((t) => [t.id] as const))("%s fails exactly what it says, and nothing on the root", async (id) => {
    const want = expectedToFail(chain, id);
    if (want === null) {
      expect(chain.root.alg.kind).toBe("ml-dsa");
      await expect(tamper(chain, id, seeded("no"))).rejects.toThrow(/needs a composite root/);
      return;
    }
    const broken = await tamper(chain, id, seeded(`tamper-${id}`));
    const result = failed(checkBroken(chain, broken));
    expect(result.root).toEqual([]);
    expect(result["end entity"]).toEqual(want);
    expect(broken.what).toMatch(/\w/);
  }, SLOW_MS);

  it("leaves the chain it was given unchanged", async () => {
    const before = chain.leaf.der.slice();
    for (const t of TAMPERS) if (expectedToFail(chain, t.id)) await tamper(chain, t.id, seeded("again"));
    expect(chain.leaf.der).toEqual(before);
  }, SLOW_MS);
});

describe("the ASN.1 rows", () => {
  const rfc = fromBase64(CERTIFICATES["ML-DSA-44"]);
  const rows = asn1Rows(rfc);

  it("start at the certificate's SEQUENCE and go depth first, in byte order", () => {
    expect(rows[0]).toMatchObject({ depth: 0, offset: 0, tag: "SEQUENCE", value: "3 elements" });
    for (let i = 1; i < rows.length; i++) expect(rows[i].offset).toBeGreaterThan(rows[i - 1].offset);
  });

  it("name the algorithm, the subject and the times as RFC 9881's example has them", () => {
    expect(rows.some((r) => r.value === "2.16.840.1.101.3.4.3.17 (id-ml-dsa-44)")).toBe(true);
    expect(rows.some((r) => r.value === '"LAMPS WG"')).toBe(true);
    expect(rows.some((r) => r.tag === "UTCTime" && r.value === "2020-02-03T04:32:10.000Z")).toBe(true);
  });

  it("account for every byte: header plus contents of the top row is the certificate", () => {
    expect(rows[0].header + rows[0].length).toBe(rfc.length);
  });

  it("name a composite by its RFC 10073 identifier", async () => {
    const chain = await makeChain("id-MLDSA65-Ed25519-SHA512", "ML-DSA-44", AT, seeded("rows"));
    const named = asn1Rows(chain.leaf.der).filter((r) => r.value.endsWith("(id-MLDSA65-Ed25519-SHA512)"));
    expect(named.map((r) => r.value)).toEqual(Array(2).fill(`${chain.root.alg.oid} (id-MLDSA65-Ed25519-SHA512)`));
  });
});
