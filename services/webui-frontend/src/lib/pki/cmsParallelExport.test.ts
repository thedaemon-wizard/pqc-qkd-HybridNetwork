/**
 * /pki's CMS SignedData beyond one composite signer, written out for Bouncy Castle 1.87 in the CI job `enterprise-pki`
 * (checklist row 4.4f.25). With PKI_EXPORT_DIR set, this writes under enterprise-pki/cms-parallel/:
 * - content.txt, the content every SignedData signs, carried or detached;
 * - the certificates, made now: an ML-DSA-87 CA's end entities for ML-DSA-44, -65 and -87, SLH-DSA-SHA2-128f and
 *   -128s, ECDSA P-256 and P-384, all with one subject (RFC 5752 counts them as one signer), RFC 10073 Appendix E's
 *   id-MLDSA65-ECDSA-P256-SHA512 certificate, and three time-stamping authorities (ML-DSA-65, ECDSA P-256,
 *   SLH-DSA-SHA2-128f) whose extKeyUsage is id-kp-timeStamping alone and critical, and one whose is not critical;
 * - SignedData the page makes and checks first: ML-DSA alone, with signed attributes and without, one of them detached;
 *   SLH-DSA, ECDSA with SHA-256, SHA-384 and SHA-512; four signers in one detached SignedData, and the same with one
 *   signature changed; three bound by RFC 5752's multiple-signatures attribute, the same with one stripped after
 *   signing and with one hash altered before; three each time-stamped (RFC 3161), the same with a token over another
 *   value, and one whose TSA's extKeyUsage is not critical;
 * - cases.tsv: one line per thing Bouncy Castle checks, "<file> <content or -> sig|ts|ms <SignerInfo index> <certificate
 *   or -> <expected>": a SignerInfo's signature (verifies or refused), its time-stamp token (verifies or refused), or its
 *   multiple-signatures attribute recomputed (present or absent).
 * Without PKI_EXPORT_DIR the file is skipped.
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { mlDsaParty } from "./build";
import { issueSigner, issueTsa, type IssuedSigner, type LabSignerKind } from "./cmsLab";
import { DIGEST_BY_NAME } from "./cmsDigests";
import {
  compositeCmsSigner, makeSignedData, signerOf, timeStampToken, verifySignedData, withSignatureChanged, withSignerRemoved,
  type CmsSigner, type SignedDataSpec, type SignerInfoOptions,
} from "./cmsSigned";
import { COMPOSITE_BY_NAME, readCompositePrivateKey } from "./composite";
import { fromBase64, toPem } from "./der";
import { APPENDIX_E } from "./vectors/rfc10073Appendices";
import { readCertificate } from "./x509";

const OUT = process.env.PKI_EXPORT_DIR;
const CONTENT = new TextEncoder().encode("A contract /pki and Bouncy Castle 1.87 each sign several ways\n");
const OTHER = new TextEncoder().encode("Not the signature value\n");

/** One line per signature, token and multiple-signatures attribute of the files below. */
const CASES = 52;

describe.skipIf(!OUT)("/pki's CMS SignedData beyond one composite signer, written out", () => {
  it("writes the certificates, the content, the page's SignedData and the cases", async () => {
    const dir = join(OUT!, "enterprise-pki", "cms-parallel");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const write = (f: string, b: Uint8Array | string) => writeFileSync(join(dir, f), b);
    write("content.txt", CONTENT);
    const ca = mlDsaParty("ML-DSA-87", "Lab CMS CA (simulated)", (n) => crypto.getRandomValues(new Uint8Array(n)));
    const s: Record<string, IssuedSigner> = {};
    const file = (kind: string) => `${kind.toLowerCase().replace(/ /g, "-")}.pem`;
    for (const kind of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s", "ECDSA P-256", "ECDSA P-384"] as LabSignerKind[]) {
      s[kind] = await issueSigner(kind, ca);
      write(file(kind), toPem("CERTIFICATE", s[kind].der));
    }
    for (const [tag, kind, critical] of [["tsa-ml-dsa-65", "ML-DSA-65", true], ["tsa-ecdsa-p256", "ECDSA P-256", true],
      ["tsa-slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f", true], ["tsa-not-critical", "ML-DSA-65", false]] as const) {
      s[tag] = await issueTsa(kind, ca, { ekuCritical: critical });
      write(`${tag}.pem`, toPem("CERTIFICATE", s[tag].der));
    }
    const t = APPENDIX_E.tests.find((x) => x.tcId === "id-MLDSA65-ECDSA-P256-SHA512")!;
    const composite = compositeCmsSigner(signerOf(await readCompositePrivateKey(COMPOSITE_BY_NAME[t.tcId], fromBase64(t.sk))), readCertificate(fromBase64(t.x5c)));
    write("composite.pem", toPem("CERTIFICATE", fromBase64(t.x5c)));
    const certFile = new Map<CmsSigner["cert"], string>([[composite.cert, "composite.pem"],
      ...Object.entries(s).map(([k, v]) => [v.signer.cert, k.startsWith("tsa-") ? `${k}.pem` : file(k)] as const)]);
    const all = [...Object.values(s).map((x) => x.signer.cert), composite.cert];

    const cases: string[] = [];
    const add = async (name: string, spec: SignedDataSpec | Uint8Array, expect: { sig?: ("verifies" | "refused")[]; ts?: ("verifies" | "refused")[]; ms?: ("present" | "absent")[] },
      detached: boolean, tsas: string[] = []) => {
      const der = spec instanceof Uint8Array ? spec : await makeSignedData(spec);
      const r = verifySignedData(der, { content: detached ? CONTENT : undefined, certificates: all });
      const content = detached ? "content.txt" : "-";
      r.signers.forEach((x, i) => {
        const sig = x.checks.filter((c) => !c.ok && !c.name.startsWith("time-stamp") && !c.name.startsWith("the multiple-signatures")).length ? "refused" : "verified";
        if (expect.sig) {
          expectEq(`${name} #${i} signature`, sig === "verified" ? "verifies" : "refused", expect.sig[i]);
          cases.push(`${name}\t${content}\tsig\t${i}\t${certFile.get(x.certificate!)}\t${expect.sig[i]}`);
        }
        if (expect.ts) {
          expectEq(`${name} #${i} token`, x.timeStamps[0]?.status === "verified" ? "verifies" : "refused", expect.ts[i]);
          cases.push(`${name}\t${content}\tts\t${i}\t${tsas[i]}\t${expect.ts[i]}`);
        }
        if (expect.ms) {
          expectEq(`${name} #${i} multiple-signatures`, x.multipleSignatures?.present ? "present" : "absent", expect.ms[i]);
          cases.push(`${name}\t${content}\tms\t${i}\t-\t${expect.ms[i]}`);
        }
      });
      write(name, der);
      return der;
    };
    const plain = (signer: CmsSigner, o: SignerInfoOptions = {}) => ({ signer, options: { signedAttributes: { signingTime: new Date() }, ...o } });
    const one = (signer: CmsSigner, o: SignerInfoOptions = {}, more: Partial<SignedDataSpec> = {}): SignedDataSpec =>
      ({ content: CONTENT, signers: [plain(signer, o)], ...more });
    const V = "verifies" as const;
    const R = "refused" as const;

    await add("ml-dsa-44.p7s", one(s["ML-DSA-44"].signer), { sig: [V] }, false);
    await add("ml-dsa-65-detached.p7s", one(s["ML-DSA-65"].signer, {}, { detached: true }), { sig: [V] }, true);
    await add("ml-dsa-87.p7s", one(s["ML-DSA-87"].signer), { sig: [V] }, false);
    await add("ml-dsa-65-bare.p7s", one(s["ML-DSA-65"].signer, { signedAttributes: false }), { sig: [V] }, false);
    await add("slh-dsa-sha2-128f.p7s", one(s["SLH-DSA-SHA2-128f"].signer), { sig: [V] }, false);
    await add("slh-dsa-sha2-128s.p7s", one(s["SLH-DSA-SHA2-128s"].signer), { sig: [V] }, false);
    await add("slh-dsa-sha2-128f-sha512.p7s", one(s["SLH-DSA-SHA2-128f"].signer, { digest: DIGEST_BY_NAME["SHA-512"] }), { sig: [V] }, false);
    await add("ecdsa-p256-sha256.p7s", one(s["ECDSA P-256"].signer), { sig: [V] }, false);
    await add("ecdsa-p256-sha512.p7s", one(s["ECDSA P-256"].signer, { digest: DIGEST_BY_NAME["SHA-512"] }), { sig: [V] }, false);
    await add("ecdsa-p384-sha384.p7s", one(s["ECDSA P-384"].signer), { sig: [V] }, false);
    const four: SignedDataSpec = { content: CONTENT, detached: true, signers: [plain(composite), plain(s["ECDSA P-256"].signer),
      plain(s["ML-DSA-65"].signer), plain(s["SLH-DSA-SHA2-128f"].signer)] };
    const parallel = await add("parallel.p7s", four, { sig: [V, V, V, V] }, true);
    const mlAt = verifySignedData(parallel, { content: CONTENT, certificates: all }).signers.findIndex((x) => x.signatureAlgorithm === "ML-DSA-65");
    await add("parallel-changed.p7s", withSignatureChanged(parallel, mlAt), { sig: [0, 1, 2, 3].map((i) => (i === mlAt ? R : V)) }, true);
    const three: SignedDataSpec = { content: CONTENT, detached: true, multipleSignatures: true,
      signers: [plain(s["ECDSA P-256"].signer), plain(s["ML-DSA-65"].signer), plain(s["SLH-DSA-SHA2-128f"].signer)] };
    const bound = await add("bound.p7s", three, { sig: [V, V, V], ms: ["present", "present", "present"] }, true);
    await add("bound-stripped.p7s", withSignerRemoved(bound, 2), { sig: [V, V], ms: ["absent", "absent"] }, true);
    const altered = await makeSignedData({ ...three, alterMultipleSignatures: 0 });
    const alteredAt = verifySignedData(altered, { content: CONTENT, certificates: all }).signers.findIndex((x) => x.signatureAlgorithm === "ecdsa-with-SHA256");
    await add("bound-altered.p7s", altered, { sig: [V, V, V], ms: [0, 1, 2].map((i) => (i === alteredAt ? "absent" : "present")) }, true);
    const stamp = (tsa: string, o: Parameters<typeof timeStampToken>[2] = {}) => (sig: Uint8Array) => timeStampToken(s[tsa].signer, sig, o);
    const stampedSpec = (o: Parameters<typeof timeStampToken>[2] = {}, tsas = ["tsa-ml-dsa-65", "tsa-ecdsa-p256", "tsa-slh-dsa-sha2-128f"]): SignedDataSpec => ({
      content: CONTENT, signers: [plain(s["ECDSA P-256"].signer, { timeStamp: stamp(tsas[0], o) }), plain(s["ML-DSA-65"].signer, { timeStamp: stamp(tsas[1], o) }),
        plain(s["SLH-DSA-SHA2-128f"].signer, { timeStamp: stamp(tsas[2], o) })] });
    // The tokens' TSAs in the order the SignerInfos are encoded, which is DER's order, not the order above.
    const tsasOf = async (spec: SignedDataSpec, der?: Uint8Array) => {
      const made = der ?? await makeSignedData(spec);
      const r = verifySignedData(made, { certificates: all });
      return { made, tsas: r.signers.map((x) => certFile.get(x.timeStamps[0].tsa!)!) };
    };
    const ok = await tsasOf(stampedSpec());
    await add("stamped.p7s", ok.made, { sig: [V, V, V], ts: [V, V, V] }, false, ok.tsas);
    const wrong = await tsasOf(stampedSpec({ imprintOf: OTHER }));
    await add("stamped-wrong-imprint.p7s", wrong.made, { sig: [V, V, V], ts: [R, R, R] }, false, wrong.tsas);
    const nc = await tsasOf(stampedSpec({}, ["tsa-not-critical", "tsa-not-critical", "tsa-not-critical"]));
    await add("stamped-not-critical.p7s", nc.made, { sig: [V, V, V], ts: [R, R, R] }, false, nc.tsas);

    write("cases.tsv", `${cases.join("\n")}\n`);
    expect(cases).toHaveLength(CASES);
  }, 180_000);
});

function expectEq(what: string, got: string, want: string | undefined) {
  if (got !== want) throw new Error(`${what}: the page says ${got}, the case says ${want}`);
}
