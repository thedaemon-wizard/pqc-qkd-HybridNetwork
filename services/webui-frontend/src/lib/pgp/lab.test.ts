/**
 * The OpenPGP lab's run (checklist row 4.4i.4): Bob reads Alice's message to its end and both her signatures
 * verify; each way of breaking it stops the read, or fails the signature's halves, where RFC 9980 says it must;
 * and the same random bytes make the same run.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { hex } from "../pki/der";
import { certificateFingerprints, PGP_TAMPERS, runPgp, type PgpTamperId } from "./lab";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`pgp lab/${label}/${n++}`), { dkLen: len });
}
const CREATED = Date.UTC(2026, 11, 3) / 1000;
const TEXT = "Testing\n";
const run = (t: PgpTamperId | null = null) => runPgp(seeded("run"), TEXT, CREATED, t);

describe("a run with nothing broken", () => {
  const r = run();

  it("reads the message to its end: Bob's PKESK, both key shares, the KEK and session key Alice used, the text", () => {
    expect(r.read.map((s) => s.name)).toEqual(["The PKESK", "ML-KEM-768 key share", "X25519 key share", "KEK", "Session key", "Message key",
      "IV", "OCB chunks and final tag", "Packets inside", "Ed25519 half", "ML-DSA-65 half", "Alice's signature"]);
    expect(r.read.every((s) => s.ok)).toBe(true);
    expect(r.stopped).toBeUndefined();
    const v = (name: string) => hex(r.read.find((s) => s.name === name)!.value!);
    expect([v("ML-KEM-768 key share"), v("X25519 key share"), v("KEK"), v("Session key")])
      .toEqual([hex(r.sent.mlkemKeyShare), hex(r.sent.ecdhKeyShare), hex(r.sent.kek), hex(r.sent.sessionKey)]);
    expect(hex(r.read[0].value!)).toBe(hex(r.bob.sub.fingerprint));
    expect(r.plaintext).toBe(TEXT);
    expect(r.inner).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
  });

  it("checks the detached signature valid, both halves", () => {
    expect(r.detachedCheck).toEqual({ left16: true, eddsa: true, mldsa: true, valid: true });
  });

  it("gives certificates whose fingerprints are the keys'", () => {
    const a = certificateFingerprints(r.aliceCertificate);
    expect([hex(a.primary), hex(a.sub)]).toEqual([hex(r.alice.primary.fingerprint), hex(r.alice.sub.fingerprint)]);
  });

  it("is made again, octet for octet, from the same random bytes", () => {
    const again = run();
    expect([hex(again.message), hex(again.detached), hex(again.aliceCertificate)]).toEqual([hex(r.message), hex(r.detached), hex(r.aliceCertificate)]);
  });
});

describe("breaking the message", () => {
  it.each(["ecdh", "mlkem"] as const)("a changed %s ciphertext gives another KEK, and AES key wrap refuses the wrapped key", (t) => {
    const r = run(t);
    expect(r.stopped).toBe("Session key");
    expect(hex(r.read.find((s) => s.name === "KEK")!.value!)).not.toBe(hex(r.sent.kek));
    expect(r.read.at(-1)).toMatchObject({ name: "Session key", ok: false });
    expect(r.plaintext).toBeUndefined();
    // The detached signature is not touched.
    expect(r.detachedCheck.valid).toBe(true);
  });

  it("a changed wrapped key keeps the KEK and is refused by AES key wrap", () => {
    const r = run("wrapped");
    expect(hex(r.read.find((s) => s.name === "KEK")!.value!)).toBe(hex(r.sent.kek));
    expect(r.stopped).toBe("Session key");
  });

  it("a changed octet of the encrypted data is refused by OCB", () => {
    const r = run("seipd");
    expect(r.stopped).toBe("OCB chunks and final tag");
    expect(hex(r.read.find((s) => s.name === "Session key")!.value!)).toBe(hex(r.sent.sessionKey));
  });

  it("read with Alice's key: the PKESK names Bob's subkey, and the session key cannot be unwrapped", () => {
    const r = run("recipient");
    expect(r.read[0]).toMatchObject({ name: "The PKESK", ok: false });
    expect(hex(r.read[0].value!)).toBe(hex(r.bob.sub.fingerprint));
    expect(r.stopped).toBe("Session key");
  });
});

describe("breaking the detached signature", () => {
  it("a changed salt changes the digest: both halves fail", () => {
    expect(run("salt").detachedCheck).toEqual({ left16: false, eddsa: false, mldsa: false, valid: false });
  });

  it("a changed Ed25519 half fails that half only, and the signature with it", () => {
    expect(run("eddsa").detachedCheck).toEqual({ left16: true, eddsa: false, mldsa: true, valid: false });
  });

  it("a changed ML-DSA-65 half fails that half only, and the signature with it", () => {
    expect(run("mldsa").detachedCheck).toEqual({ left16: true, eddsa: true, mldsa: false, valid: false });
  });

  it.each(["signer", "text"] as const)("checked with %s changed, both halves fail", (t) => {
    expect(run(t).detachedCheck).toMatchObject({ eddsa: false, mldsa: false, valid: false });
  });

  it("does not touch the message: Bob still reads it to its end", () => {
    for (const t of ["salt", "eddsa", "mldsa", "signer", "text"] as const) {
      const r = run(t);
      expect(r.stopped, t).toBeUndefined();
      expect(r.inner?.valid, t).toBe(true);
    }
  });
});

describe("the list of ways to break it", () => {
  it("names each one once, five on the message and five on the signature", () => {
    expect(new Set(PGP_TAMPERS.map((t) => t.id)).size).toBe(PGP_TAMPERS.length);
    expect(PGP_TAMPERS.filter((t) => t.on === "message")).toHaveLength(5);
    expect(PGP_TAMPERS.filter((t) => t.on === "signature")).toHaveLength(5);
  });
});
