/**
 * The OpenPGP lab's code reads what Bouncy Castle 1.87 makes (checklist row 4.4i.6): its RFC 9980 key (ML-DSA-65+Ed25519,
 * a signing subkey and an ML-KEM-768+X25519 encryption subkey, as BC's key generator makes them), a detached
 * signature by it, and a message BC encrypted to the page's Bob and signed. tools/enterprise-pki/PgpAgrees.java writes
 * them to BC_PGP_DIR in the CI job enterprise-pki, after src/lib/pgp/pgpExport.test.ts wrote Bob's key to
 * PGP_EXPORT_DIR. Skipped unless both are set.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hex } from "../pki/der";
import { dearmor, fingerprintV6, PACKET, readLiteral, readPackets, readPkeskV6, readSignatureV6, readV6Key, v6SecretMaterial } from "./packets";
import { readPastedCertificate, verifyPastedSignature } from "./paste";
import { decapsulate, decryptSeipdV2, verifyComposite } from "./rfc9980";

const BC = process.env.BC_PGP_DIR;
const EXPORT = process.env.PGP_EXPORT_DIR;
const file = (dir: string, name: string) => readFileSync(join(dir, name), "utf8");

describe.skipIf(!BC || !EXPORT)("the OpenPGP lab reads what Bouncy Castle 1.87 makes", () => {
  // Read when a test runs, not when the suite is collected: a skipped suite's body still runs, without the files.
  let cert: ReturnType<typeof readPastedCertificate>;
  let text: string;
  beforeAll(() => {
    cert = readPastedCertificate(file(BC!, "bc.cert.asc"));
    text = file(BC!, "bc.text.txt");
  });

  it("reads Bouncy Castle's certificate: a version 6 ML-DSA-65+Ed25519 primary key, and every self-signature it checks verifies", () => {
    expect(cert.refused).toBeUndefined();
    expect(cert.keys[0]).toMatchObject({ role: "primary", version: 6, algorithm: 30 });
    expect(cert.keys.filter((k) => k.role === "subkey").map((k) => k.algorithm).sort()).toEqual([30, 35]);
    const checked = cert.selfSignatures.filter((s) => typeof s.result !== "string");
    expect(checked.map((s) => s.type).sort()).toEqual(["0x18", "0x18", "0x1F"]);
    for (const s of checked) expect(s.result, s.type).toMatchObject({ eddsa: true, mldsa: true, valid: true });
  });

  it("verifies Bouncy Castle's detached signature with the key its issuer names, and not over another text", () => {
    const sig = file(BC!, "bc.detached.asc");
    const good = verifyPastedSignature(cert, sig, text);
    expect(good.refused).toBeUndefined();
    expect(["primary", "subkey"]).toContain(good.issuerKey);
    expect(good.result).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
    expect(verifyPastedSignature(cert, sig, `${text}!`).result?.valid).toBe(false);
  });

  it("decrypts Bouncy Castle's message with the page's Bob, and its signature verifies, both halves", () => {
    const bob = readPackets(dearmor(file(join(EXPORT!, "pgp"), "bob.key.asc")));
    const sub = readV6Key(bob.find((p) => p.tag === PACKET.secretSubkey)!.body);
    const message = readPackets(dearmor(file(BC!, "bc.message.asc")));
    const pkesk = readPkeskV6(message.find((p) => p.tag === PACKET.pkesk)!.body);
    expect(pkesk.algorithm).toBe(35);
    expect(hex(pkesk.fingerprint!)).toBe(hex(fingerprintV6(sub.publicBody)));
    const d = decapsulate(pkesk, sub.material, v6SecretMaterial(sub));
    expect(d.sessionKey).toBeDefined();
    const plain = decryptSeipdV2(message.find((p) => p.tag === PACKET.seipd)!.body, d.sessionKey!);
    expect(plain).not.toBeNull();
    const inner = readPackets(plain!);
    expect(inner.map((p) => p.tag)).toEqual([PACKET.onePassSignature, PACKET.literal, PACKET.signature]);
    const literal = readLiteral(inner[1].body);
    expect(new TextDecoder().decode(literal.data)).toBe(text);
    const sig = readSignatureV6(inner[2].body);
    // The one-pass signature names its signer by fingerprint, after its salt (RFC 9580 section 5.4).
    const ops = inner[0].body;
    const signerFingerprint = hex(ops.subarray(5 + ops[4], 5 + ops[4] + 32));
    const signer = cert.signingKeys.find((k) => k.fingerprint === signerFingerprint);
    expect(signer).toBeDefined();
    expect(verifyComposite(sig, signer!.material, literal.data)).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
  });
});
