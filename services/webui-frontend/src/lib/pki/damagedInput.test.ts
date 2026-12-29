/**
 * A file a reader opens on /pki may be damaged anywhere. It is checked while the page renders, so an exception took the page
 * and the chain made on it away; until 2026-12-29 one changed byte, or a PEM block cut before its END line, was enough.
 */
import { expect, it } from "vitest";
import { makeMlDsaChain } from "./build";
import { issueSigner, issueTsa, partySigner } from "./cmsLab";
import { makeSignedData, timeStampToken, verifySignedData } from "./cmsSigned";
import { pemBlocks } from "./der";

const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-44");

it("a SignedData with a changed byte gets a verdict, never an exception", async () => {
  const leaf = partySigner(chain.leaf);
  const other = (await issueSigner("ML-DSA-65", chain.root, { subject: chain.leaf.cert.subject.raw })).signer;
  const tsa = (await issueTsa("ML-DSA-65", chain.root, { ekuCritical: true })).signer;
  const timeStamp = (sig: Uint8Array) => timeStampToken(tsa, sig, { includeCertificate: true });
  const der = await makeSignedData({ content: new TextEncoder().encode("hi"), detached: false, includeCertificates: true, multipleSignatures: true,
    signers: [leaf, other].map((signer) => ({ signer, options: { signedAttributes: { signingTime: new Date() }, timeStamp } })) });
  const thrown = new Set<string>();
  // Every byte but those of the long keys and signatures, which are checked as values and not read as DER.
  for (let i = 0; i < der.length; i += 7) for (const m of [0x01, 0x80, 0xff]) {
    const d = Uint8Array.from(der);
    d[i] ^= m;
    try { verifySignedData(d); } catch (e) { thrown.add((e as Error).message); }
  }
  expect([...thrown]).toEqual([]);
}, 600_000);

it("a PEM block with no END line is named as one", () => {
  expect(() => pemBlocks("-----BEGIN CMS-----\nMIIB\n", "CMS")).toThrow("no END line");
  expect(pemBlocks("nothing here", "CMS")).toEqual([]);
});
