/**
 * The steps `/pgp` replays, read from the run's own record (checklist row 4.4i.7): a run Bob reads to its end
 * replays the certificates, what Alice computes, the message, each row of Bob's read and the detached signature,
 * lighting each end's keys and signature only where that end holds them; each way of breaking the message ends at
 * the encrypted message, at the row of the table that failed; each way of breaking the detached signature ends at the
 * detached signature, with the halves that failed.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { PGP_TAMPERS, runPgp, type PgpTamperId } from "../pgp/lab";
import { makeCompositeKey } from "../pgp/write";
import { DETACHED_SIGNATURE, ENCRYPTED_MESSAGE, PGP_LANES, PGP_ROWS, pgpSteps } from "./pgpSteps";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const CREATED = Date.UTC(2026, 11, 3, 12) / 1000;
const random = seeded("pgp replay keys");
const KEYS = { alice: makeCompositeKey(random, CREATED), bob: makeCompositeKey(random, CREATED), carol: makeCompositeKey(random, CREATED) };
const runOf = (tamper: PgpTamperId | null = null) => runPgp(seeded(`pgp replay/${tamper}`), "Testing\n", CREATED, tamper, KEYS);
const said = (steps: ReturnType<typeof pgpSteps>) => steps.map((s) => s.message?.name ?? s.label);
const litBy = (steps: ReturnType<typeof pgpSteps>) => steps.flatMap((s) => s.lights);

describe("a run Bob reads to its end", () => {
  const run = runOf();
  const steps = pgpSteps(run);

  it("replays the certificates, Alice's work, the message, Bob's read and the detached signature, in that order", () => {
    expect(said(steps)).toEqual([
      "Alice's v6 keys", "Bob's v6 keys", "Bob's certificate", "Alice's certificate", "signs, both halves", "session key, KEK, wrap",
      "HKDF, then AES-256-OCB", ENCRYPTED_MESSAGE, "✓ The PKESK", "both key shares", "KEK, SHA3-256", "✓ Session key",
      "message key and IV", "✓ OCB chunks and final tag", "packets inside", "✓ Ed25519 half", "✓ ML-DSA-65 half",
      "✓ Alice's signature", DETACHED_SIGNATURE, "✓ The Ed25519 half", "✓ The ML-DSA-65 half", "✓ both halves",
    ]);
    const messages = steps.filter((s) => s.message).map((s) => [s.message!.from, s.message!.to, s.message!.name]);
    expect(messages).toEqual([["bob", "alice", "Bob's certificate"], ["alice", "bob", "Alice's certificate"],
      ["alice", "bob", ENCRYPTED_MESSAGE], ["alice", "bob", DETACHED_SIGNATURE]]);
  });

  it("says each message's size as the run made it", () => {
    const detail = (name: string) => steps.find((s) => s.message?.name === name)!.message!.detail;
    expect(detail(ENCRYPTED_MESSAGE)).toBe(`${run.message.length.toLocaleString("en-US")} B`);
    expect(detail("Bob's certificate")).toBe(`${run.bobCertificate.length.toLocaleString("en-US")} B`);
    expect(detail(DETACHED_SIGNATURE)).toBe(`${run.detached.length.toLocaleString("en-US")} B`);
  });

  it("lights Alice's cells as she makes them, and Bob's only where his read got them", () => {
    expect(litBy(steps)).toEqual(["signature:alice", "session:alice", "message:alice", "session:bob", "message:bob", "signature:bob"]);
    const cells = new Set(PGP_ROWS.flatMap((r) => PGP_LANES.map((l) => `${r.id}:${l.id}`)));
    for (const c of litBy(steps)) expect(cells.has(c), c).toBe(true);
    expect(steps.filter((s) => s.failure || (s.check && !s.check.ok))).toEqual([]);
  });

  it("names each checked row as the page's table does, and every row of the read is drawn", () => {
    const checks = steps.filter((s) => s.check).map((s) => s.check!.name);
    expect(checks).toEqual(["The PKESK", "Session key", "OCB chunks and final tag", "Ed25519 half", "ML-DSA-65 half", "Alice's signature",
      "The Ed25519 half", "The ML-DSA-65 half", "The signature: both halves"]);
    const drawn = steps.map((s) => s.text).join("\n");
    for (const r of run.read) expect(drawn).toMatch(new RegExp(r.name === "ML-KEM-768 key share" ? "ML-KEM-768 ciphertext"
      : r.name === "X25519 key share" ? "X25519 with the ephemeral key" : r.name === "Message key" || r.name === "IV" ? "message key and IV"
        : r.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  });
});

describe("each way of breaking the message ends at the encrypted message", () => {
  it.each([
    ["ecdh", "Session key", "no session key"],
    ["mlkem", "Session key", "no session key"],
    ["wrapped", "Session key", "no session key"],
    ["seipd", "OCB chunks and final tag", "no plaintext"],
    ["recipient", "Session key", "no session key"],
  ] as const)("%s: the read fails at %s and stops with %s", (tamper, failed, alert) => {
    const steps = pgpSteps(runOf(tamper));
    const last = steps.at(-1)!;
    expect(last.failure).toMatchObject({ message: ENCRYPTED_MESSAGE, from: "alice", by: "bob", alert });
    expect(last.label).toBe(`✕ ${alert}`);
    expect(steps.at(-2)!.check).toEqual({ name: failed, ok: false });
    // Nothing after the stop: no detached signature, and Bob holds no key the failed row would have given him.
    expect(said(steps)).not.toContain(DETACHED_SIGNATURE);
    expect(litBy(steps)).not.toContain("signature:bob");
    if (failed === "Session key") expect(litBy(steps).filter((c) => c.endsWith(":bob"))).toEqual([]);
  });

  it("reading with Alice's key marks the PKESK, which names Bob's subkey, and goes on to the session key", () => {
    const steps = pgpSteps(runOf("recipient"));
    expect(steps.find((s) => s.check?.name === "The PKESK")!.check!.ok).toBe(false);
    expect(steps.find((s) => s.label === "both key shares")!.text).toContain("with Alice's subkey");
  });
});

describe("each way of breaking the detached signature ends at the detached signature", () => {
  const signatureTampers = PGP_TAMPERS.filter((t) => t.on === "signature").map((t) => t.id);

  it("covers every tamper on the signature the page offers", () => {
    expect(signatureTampers).toEqual(["salt", "eddsa", "mldsa", "signer", "text"]);
  });

  it.each([
    ["salt", false, false],
    ["eddsa", false, true],
    ["mldsa", true, false],
    ["signer", false, false],
    ["text", false, false],
  ] as const)("%s: the message reads to its end, and the halves that fail are drawn so", (tamper, eddsa, mldsa) => {
    const steps = pgpSteps(runOf(tamper));
    expect(steps.find((s) => s.check?.name === "Alice's signature")!.check!.ok).toBe(true);
    expect(steps.find((s) => s.check?.name === "The Ed25519 half")!.check!.ok).toBe(eddsa);
    expect(steps.find((s) => s.check?.name === "The ML-DSA-65 half")!.check!.ok).toBe(mldsa);
    const last = steps.at(-1)!;
    expect(last.failure).toMatchObject({ message: DETACHED_SIGNATURE, from: "alice", by: "bob", alert: "not valid" });
    expect(last.text).toContain([!eddsa && "the Ed25519 half", !mldsa && "the ML-DSA-65 half"].filter(Boolean).join(" and "));
  });

  it("says whose key and which text a broken check used", () => {
    expect(pgpSteps(runOf("signer")).find((s) => s.check?.name === "The Ed25519 half")!.text).toContain("with Carol's key");
    expect(pgpSteps(runOf("text")).find((s) => s.check?.name === "The Ed25519 half")!.text).toContain("exclamation mark");
  });
});
