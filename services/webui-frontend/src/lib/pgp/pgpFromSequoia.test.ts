/**
 * The OpenPGP lab's code reads what sq 1.5.1 (Sequoia PGP, sequoia-openpgp 2.5.0 with its OpenSSL backend) makes
 * (checklist row 4.4i.11). tools/sequoia/sq_agrees.py writes it to SEQUOIA_PGP_DIR in the CI job sequoia, after
 * src/lib/pgp/pgpExport.test.ts wrote Bob's key to PGP_EXPORT_DIR. Skipped unless both are set.
 *
 * - A key of RFC 9980's mandatory pair as `sq key generate` lays one out: an ML-DSA-65+Ed25519 primary key for
 *   certification, ML-DSA-65+Ed25519 subkeys for signing and for authentication, each binding carrying the subkey's
 *   embedded primary key binding signature (0x19, RFC 9580 section 5.2.1), and an ML-KEM-768+X25519 subkey; a
 *   detached binary signature by the signing subkey with SHA2-512; and a message to the page's Bob, signed by it,
 *   whose version 2 SEIPD holds a Padding packet after the signature (RFC 9580 section 5.14) and whose signature
 *   names Bob in its Intended Recipient Fingerprint subpacket (section 5.2.3).
 * - A key of RFC 9980's SHOULD pair (ML-DSA-87+Ed448, ML-KEM-1024+X448), its detached signature, and a message sq
 *   encrypted to that key, which the page decrypts with the secret key sq wrote (made for that run only).
 * - An SLH-DSA-SHAKE-128s key and signature (algorithm 32, a MAY of RFC 9980 section 2.1), which the page names and
 *   refuses: it verifies algorithms 30 and 31 only.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hex } from "../pki/der";
import { concat, dearmor, fingerprintV6, PACKET, readLiteral, readPackets, readPkeskV6, readSignatureV6, readV6Key, v6SecretMaterial,
  type Packet } from "./packets";
import { readPastedCertificate, verifyPastedSignature } from "./paste";
import { decapsulate, decryptSeipdV2, verifyComposite } from "./rfc9980";
import { keyHashData } from "./write";

const SEQUOIA = process.env.SEQUOIA_PGP_DIR;
const EXPORT = process.env.PGP_EXPORT_DIR;
const file = (dir: string, name: string) => readFileSync(join(dir, name), "utf8");
/** RFC 9580 section 9.5's SHA2-512, which sq signs with. */
const SHA2_512 = 10;
/** RFC 9580 section 5.2.3: the embedded signature and intended recipient fingerprint subpackets; 5.14: Padding. */
const EMBEDDED_SIGNATURE = 32;
const INTENDED_RECIPIENT = 35;
const PADDING = 21;
const BOTH_HALVES = { left16: true, eddsa: true, mldsa: true, valid: true };

/** A version 6 signature's hashed subpackets (RFC 9580 section 5.2.3): type and data. */
function hashedSubpackets(hashedPart: Uint8Array): { type: number; data: Uint8Array }[] {
  const area = hashedPart.subarray(8);
  const out: { type: number; data: Uint8Array }[] = [];
  for (let i = 0; i < area.length;) {
    const o = area[i];
    const [n, skip] = o < 192 ? [o, 1] : o < 255 ? [((o - 192) << 8) + area[i + 1] + 192, 2]
      : [((area[i + 1] << 24) | (area[i + 2] << 16) | (area[i + 3] << 8) | area[i + 4]) >>> 0, 5];
    i += skip;
    out.push({ type: area[i] & 0x7f, data: area.subarray(i + 1, i + n) });
    i += n;
  }
  return out;
}

/** The secret subkey of the first secret subkey packet of `algorithm` in an armored transferable secret key. */
function secretSubkey(armored: string, algorithm: number) {
  const packets = readPackets(dearmor(armored));
  return packets.filter((p) => p.tag === PACKET.secretSubkey).map((p) => readV6Key(p.body)).find((k) => k.algorithm === algorithm)!;
}

/** The message's PKESK decapsulated with `sub`, its SEIPD decrypted: the session key and the packets inside. */
function open(message: Packet[], sub: ReturnType<typeof readV6Key>) {
  expect(message.map((p) => p.tag)).toEqual([PACKET.pkesk, PACKET.seipd]);
  const pkesk = readPkeskV6(message[0].body);
  expect(pkesk.algorithm).toBe(sub.algorithm);
  expect(hex(pkesk.fingerprint!)).toBe(hex(fingerprintV6(sub.publicBody)));
  const d = decapsulate(pkesk, sub.material, v6SecretMaterial(sub));
  expect(d.sessionKey).toBeDefined();
  const plain = decryptSeipdV2(message[1].body, d.sessionKey!);
  expect(plain).not.toBeNull();
  return { sessionKey: hex(d.sessionKey!), inner: readPackets(plain!) };
}

describe.skipIf(!SEQUOIA || !EXPORT)("the OpenPGP lab reads what sq 1.5.1 makes", () => {
  // Read when a test runs, not when the suite is collected: a skipped suite's body still runs, without the files.
  let cert: ReturnType<typeof readPastedCertificate>;
  let text: string;
  beforeAll(() => {
    cert = readPastedCertificate(file(SEQUOIA!, "sequoia.cert.asc"));
    text = file(SEQUOIA!, "sequoia.text.txt");
  });

  it("reads sq's certificate: ML-DSA-65+Ed25519 primary, signing and authentication keys and an ML-KEM-768+X25519 subkey, every self-signature and back-signature verifying", () => {
    expect(cert.refused).toBeUndefined();
    expect(cert.keys[0]).toMatchObject({ role: "primary", version: 6, algorithm: 30 });
    expect(cert.keys.slice(1).map((k) => [k.role, k.version, k.algorithm]).sort())
      .toEqual([["subkey", 6, 30], ["subkey", 6, 30], ["subkey", 6, 35]]);
    expect(cert.selfSignatures.map((s) => s.type).sort()).toEqual(["0x18", "0x18", "0x18", "0x1F"]);
    for (const s of cert.selfSignatures) expect(s.result, s.type).toEqual(BOTH_HALVES);
    // The page's certificate reader does not check a signing subkey's embedded primary key binding signature (0x19);
    // its composite verification does, with the subkey's own key over the primary key and the subkey.
    const packets = readPackets(dearmor(file(SEQUOIA!, "sequoia.cert.asc")));
    const primary = readV6Key(packets[0].body);
    let backSignatures = 0;
    packets.forEach((p, i) => {
      if (p.tag !== PACKET.publicSubkey) return;
      const sub = readV6Key(p.body);
      const binding = readSignatureV6(packets[i + 1].body);
      expect(binding.type).toBe(0x18);
      const embedded = hashedSubpackets(binding.hashedPart).filter((s) => s.type === EMBEDDED_SIGNATURE);
      expect(embedded).toHaveLength(sub.algorithm === 30 ? 1 : 0);
      for (const e of embedded) {
        const back = readSignatureV6(e.data);
        expect(back.type).toBe(0x19);
        expect(verifyComposite(back, sub.material, concat(keyHashData(primary.publicBody), keyHashData(sub.publicBody)))).toEqual(BOTH_HALVES);
        backSignatures++;
      }
    });
    expect(backSignatures).toBe(2);
  });

  it("verifies sq's detached binary signature with the signing subkey its issuer names, and not over another text", () => {
    const sig = file(SEQUOIA!, "sequoia.detached.asc");
    const good = verifyPastedSignature(cert, sig, text);
    expect(good.refused).toBeUndefined();
    expect(good.signatureType).toBe("0x00");
    expect(good.issuerKey).toBe("subkey");
    expect(cert.signingKeys.find((k) => k.fingerprint === good.issuer)?.role).toBe("subkey");
    expect(good.result).toEqual(BOTH_HALVES);
    expect(readSignatureV6(readPackets(dearmor(sig))[0].body).hashAlgorithm).toBe(SHA2_512);
    expect(verifyPastedSignature(cert, sig, `${text}!`).result?.valid).toBe(false);
  });

  it("decrypts sq's message with the page's Bob to the session key sq used, its SHA2-512 signature verifying, both halves", () => {
    const bobArmored = file(join(EXPORT!, "pgp"), "bob.key.asc");
    const bobPrimary = readV6Key(readPackets(dearmor(bobArmored))[0].body);
    const { sessionKey, inner } = open(readPackets(dearmor(file(SEQUOIA!, "sequoia.message.asc"))), secretSubkey(bobArmored, 35));
    expect(sessionKey).toBe(file(SEQUOIA!, "sequoia.session-key.txt").trim());
    expect(inner.map((p) => p.tag)).toEqual([PACKET.onePassSignature, PACKET.literal, PACKET.signature, PADDING]);
    const literal = readLiteral(inner[1].body);
    expect(new TextDecoder().decode(literal.data)).toBe(text);
    const sig = readSignatureV6(inner[2].body);
    expect(sig.hashAlgorithm).toBe(SHA2_512);
    // The one-pass signature names its signer by fingerprint, after its salt (RFC 9580 section 5.4).
    const ops = inner[0].body;
    const signerFingerprint = hex(ops.subarray(5 + ops[4], 5 + ops[4] + 32));
    const signer = cert.signingKeys.find((k) => k.fingerprint === signerFingerprint);
    expect(signer?.role).toBe("subkey");
    expect(verifyComposite(sig, signer!.material, literal.data)).toEqual(BOTH_HALVES);
    const recipient = hashedSubpackets(sig.hashedPart).find((s) => s.type === INTENDED_RECIPIENT);
    expect(recipient && hex(recipient.data)).toBe(`06${hex(fingerprintV6(bobPrimary.publicBody))}`);
  });

  it("reads sq's ML-DSA-87+Ed448 and ML-KEM-1024+X448 key, verifies its signature, and decrypts its message with sq's own secret key", () => {
    const c87 = readPastedCertificate(file(SEQUOIA!, "sequoia87.cert.asc"));
    expect(c87.refused).toBeUndefined();
    expect(c87.keys.map((k) => [k.role, k.version, k.algorithm]).sort())
      .toEqual([["primary", 6, 31], ["subkey", 6, 31], ["subkey", 6, 31], ["subkey", 6, 36]]);
    expect(c87.selfSignatures).toHaveLength(4);
    for (const s of c87.selfSignatures) expect(s.result, s.type).toEqual(BOTH_HALVES);
    const detached = verifyPastedSignature(c87, file(SEQUOIA!, "sequoia87.detached.asc"), text);
    expect(detached.issuerKey).toBe("subkey");
    expect(detached.result).toEqual(BOTH_HALVES);
    const { sessionKey, inner } = open(readPackets(dearmor(file(SEQUOIA!, "sequoia87.message.asc"))),
      secretSubkey(file(SEQUOIA!, "sequoia87.key.asc"), 36));
    expect(sessionKey).toBe(file(SEQUOIA!, "sequoia87.session-key.txt").trim());
    expect(inner.map((p) => p.tag)).toEqual([PACKET.onePassSignature, PACKET.literal, PACKET.signature, PADDING]);
    const literal = readLiteral(inner[1].body);
    expect(new TextDecoder().decode(literal.data)).toBe(text);
    const ops = inner[0].body;
    const signer = c87.signingKeys.find((k) => k.fingerprint === hex(ops.subarray(5 + ops[4], 5 + ops[4] + 32)));
    expect(verifyComposite(readSignatureV6(inner[2].body), signer!.material, literal.data)).toEqual(BOTH_HALVES);
  });

  it("names sq's SLH-DSA-SHAKE-128s key and refuses to check its signatures: RFC 9980 makes SLH-DSA a MAY, and the page verifies 30 and 31 only", () => {
    const slh = readPastedCertificate(file(SEQUOIA!, "sequoia-slh.cert.asc"));
    expect(slh.refused).toBeUndefined();
    expect(slh.keys.map((k) => [k.role, k.algorithm, k.algorithmName])).toEqual([["primary", 32, "SLH-DSA-SHAKE-128s"], ["subkey", 32, "SLH-DSA-SHAKE-128s"]]);
    expect(slh.signingKeys).toEqual([]);
    expect(slh.selfSignatures.map((s) => s.type).sort()).toEqual(["0x18", "0x1F"]);
    for (const s of slh.selfSignatures) expect(s.result).toBe("algorithm 32 (SLH-DSA-SHAKE-128s): this lab verifies RFC 9980's 30 and 31 only");
    const checked = verifyPastedSignature(slh, file(SEQUOIA!, "sequoia-slh.detached.asc"), text);
    expect(checked.result).toBeUndefined();
    expect(checked.refused).toBe("Algorithm 32 (SLH-DSA-SHAKE-128s): this lab verifies RFC 9980's 30 and 31 only.");
  });
});
