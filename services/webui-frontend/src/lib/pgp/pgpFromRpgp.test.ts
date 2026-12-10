/**
 * The OpenPGP lab's code reads what rPGP 0.22.0 makes (checklist row 4.4i.9): its RFC 9980 key (a version 6
 * ML-DSA-65+Ed25519 primary key with an ML-KEM-768+X25519 subkey, no User ID), a detached text signature by it with
 * SHA3-256, and a message rPGP encrypted to the page's Bob (a version 2 SEIPD, AES-256 and OCB) and signed with
 * SHA3-256. tools/rpgp writes them to RPGP_PGP_DIR in the CI job enterprise-pki, after src/lib/pgp/pgpExport.test.ts
 * wrote Bob's key to PGP_EXPORT_DIR. Skipped unless both are set.
 *
 * Bouncy Castle's objects (pgpFromBouncyCastle.test.ts) are signed with a binary signature; rPGP's detached one is a
 * text signature (type 0x01), so the page's CR LF canonical form is what makes it verify.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hex } from "../pki/der";
import { dearmor, fingerprintV6, PACKET, readLiteral, readPackets, readPkeskV6, readSignatureV6, readV6Key, v6SecretMaterial } from "./packets";
import { readPastedCertificate, verifyPastedSignature } from "./paste";
import { decapsulate, decryptSeipdV2, verifyComposite } from "./rfc9980";

const RPGP = process.env.RPGP_PGP_DIR;
const EXPORT = process.env.PGP_EXPORT_DIR;
const file = (dir: string, name: string) => readFileSync(join(dir, name), "utf8");
/** RFC 9580 section 9.5's SHA3-256, which rPGP signs with here; the page's own signatures use SHA2-256 (8). */
const SHA3_256 = 12;

describe.skipIf(!RPGP || !EXPORT)("the OpenPGP lab reads what rPGP 0.22.0 makes", () => {
  // Read when a test runs, not when the suite is collected: a skipped suite's body still runs, without the files.
  let cert: ReturnType<typeof readPastedCertificate>;
  let text: string;
  beforeAll(() => {
    cert = readPastedCertificate(file(RPGP!, "rpgp.cert.asc"));
    text = file(RPGP!, "rpgp.text.txt");
  });

  it("reads rPGP's certificate: a version 6 ML-DSA-65+Ed25519 primary key and an ML-KEM-768+X25519 subkey, both self-signatures verifying", () => {
    expect(cert.refused).toBeUndefined();
    expect(cert.keys.map((k) => [k.role, k.version, k.algorithm])).toEqual([["primary", 6, 30], ["subkey", 6, 35]]);
    const checked = cert.selfSignatures.filter((s) => typeof s.result !== "string");
    expect(checked.map((s) => s.type).sort()).toEqual(["0x18", "0x1F"]);
    for (const s of checked) expect(s.result, s.type).toMatchObject({ eddsa: true, mldsa: true, valid: true });
  });

  it("verifies rPGP's detached text signature with the primary key it names, and not over another text", () => {
    const sig = file(RPGP!, "rpgp.detached.asc");
    const good = verifyPastedSignature(cert, sig, text);
    expect(good.refused).toBeUndefined();
    expect(good.signatureType).toBe("0x01");
    expect(good.issuerKey).toBe("primary");
    expect(good.result).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
    expect(readSignatureV6(readPackets(dearmor(sig))[0].body).hashAlgorithm).toBe(SHA3_256);
    expect(verifyPastedSignature(cert, sig, `${text}!`).result?.valid).toBe(false);
  });

  it("decrypts rPGP's message with the page's Bob, and its SHA3-256 signature verifies, both halves", () => {
    const bob = readPackets(dearmor(file(join(EXPORT!, "pgp"), "bob.key.asc")));
    const sub = readV6Key(bob.find((p) => p.tag === PACKET.secretSubkey)!.body);
    const message = readPackets(dearmor(file(RPGP!, "rpgp.message.asc")));
    expect(message.map((p) => p.tag)).toEqual([PACKET.pkesk, PACKET.seipd]);
    const pkesk = readPkeskV6(message[0].body);
    expect(pkesk.algorithm).toBe(35);
    expect(hex(pkesk.fingerprint!)).toBe(hex(fingerprintV6(sub.publicBody)));
    const d = decapsulate(pkesk, sub.material, v6SecretMaterial(sub));
    expect(d.sessionKey).toBeDefined();
    const plain = decryptSeipdV2(message[1].body, d.sessionKey!);
    expect(plain).not.toBeNull();
    const inner = readPackets(plain!);
    expect(inner.map((p) => p.tag)).toEqual([PACKET.onePassSignature, PACKET.literal, PACKET.signature]);
    const literal = readLiteral(inner[1].body);
    expect(new TextDecoder().decode(literal.data)).toBe(text);
    const sig = readSignatureV6(inner[2].body);
    expect(sig.hashAlgorithm).toBe(SHA3_256);
    // The one-pass signature names its signer by fingerprint, after its salt (RFC 9580 section 5.4).
    const ops = inner[0].body;
    const signerFingerprint = hex(ops.subarray(5 + ops[4], 5 + ops[4] + 32));
    expect(signerFingerprint).toBe(cert.keys[0].fingerprint);
    const signer = cert.signingKeys.find((k) => k.fingerprint === signerFingerprint);
    expect(signer).toBeDefined();
    expect(verifyComposite(sig, signer!.material, literal.data)).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
  });
});
