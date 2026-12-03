/**
 * The steps of one `/pgp` run, from what the run recorded (docs/lab-diagrams-design.md, rules of section 2): the
 * certificates the two exchange, what Alice computes before she sends, the message, Bob's read of it, and the
 * detached signature with its check.
 *
 * Only the run's own record decides what is drawn. Bob's steps are the rows of the page's table (`run.read`), the
 * two key shares and the message key and IV each drawn as one step, so a check that failed is drawn with the name the
 * table gives it. A cell of the side panel lights where that end holds the key or the signature: Alice's when she
 * makes them, Bob's only where his read got them (the session key unwrapped, the message key derived, both halves of
 * the signature inside verified). A read that stopped ends at the encrypted message; a detached signature that does
 * not verify ends at the detached signature. The figure says nothing a reader of the table could not.
 */
import type { PgpRun } from "../pgp/lab";
import type { ReplayStep } from "./replay";

export const PGP_LANES = [
  { id: "alice", label: "Alice" },
  { id: "bob", label: "Bob" },
] as const;

/** What each end holds, lit at that end on its own. */
export const PGP_ROWS = [
  { id: "session", label: "Session key" },
  { id: "message", label: "Message key, IV" },
  { id: "signature", label: "Alice's signature" },
] as const;

/** The names of the two messages a broken run can stop at, as the figure draws them. */
export const ENCRYPTED_MESSAGE = "Encrypted message";
export const DETACHED_SIGNATURE = "Detached signature";

/** The table's row names (src/lib/pgp/lab.ts), and the few words the figure draws for each. */
const READ_LABEL: Record<string, string> = {
  "The PKESK": "The PKESK",
  KEK: "KEK, SHA3-256",
  "Session key": "Session key",
  "OCB chunks and final tag": "OCB chunks and final tag",
  "Packets inside": "packets inside",
  "Ed25519 half": "Ed25519 half",
  "ML-DSA-65 half": "ML-DSA-65 half",
  "Alice's signature": "Alice's signature",
};

/** The rows whose result the figure marks with a tick or a cross: the ones that can fail. */
const CHECKED = new Set(["The PKESK", "Session key", "OCB chunks and final tag", "Ed25519 half", "ML-DSA-65 half", "Alice's signature"]);

const octets = (n: number) => `${n.toLocaleString("en-US")} B`;

export function pgpSteps(run: PgpRun): ReplayStep[] {
  const steps: ReplayStep[] = [];
  const reader = run.tamper === "recipient" ? "Alice's" : "Bob's";

  steps.push({ label: "Alice's v6 keys", actor: "alice", lights: [],
    text: "Alice makes her version 6 keys: an ML-DSA-65+Ed25519 primary key and an ML-KEM-768+X25519 subkey (RFC 9980)." });
  steps.push({ label: "Bob's v6 keys", actor: "bob", lights: [],
    text: "Bob makes his: an ML-DSA-65+Ed25519 primary key and an ML-KEM-768+X25519 subkey." });
  steps.push({ label: "Bob's certificate", lights: [],
    message: { from: "bob", to: "alice", name: "Bob's certificate", detail: octets(run.bobCertificate.length) },
    text: `Bob's certificate reaches Alice: his primary key, a direct key signature, his subkey and its binding signature, `
      + `${octets(run.bobCertificate.length).replace(" B", " octets")}.` });
  steps.push({ label: "Alice's certificate", lights: [],
    message: { from: "alice", to: "bob", name: "Alice's certificate", detail: octets(run.aliceCertificate.length) },
    text: "Alice's certificate reaches Bob, who will check her signatures with it." });

  steps.push({ label: "signs, both halves", actor: "alice", lights: ["signature:alice"],
    text: "Alice signs her text with both halves of her primary key, Ed25519 and ML-DSA-65, over one SHA2-256 digest (RFC 9980 section 5.2)." });
  steps.push({ label: "session key, KEK, wrap", actor: "alice", lights: ["session:alice"],
    text: "Alice makes a session key, encapsulates to Bob's ML-KEM-768 key, does X25519 with a fresh ephemeral key, combines both "
      + "shares into the KEK with SHA3-256 (RFC 9980 section 4.2.1) and wraps the session key with AES-256 key wrap." });
  steps.push({ label: "HKDF, then AES-256-OCB", actor: "alice", lights: ["message:alice"],
    text: "Alice derives the message key and IV with HKDF-SHA256 and encrypts the one-pass signature, the literal data and her "
      + "signature with AES-256-OCB, in chunks of 4,096 octets (RFC 9580 section 5.13.2)." });
  steps.push({ label: ENCRYPTED_MESSAGE, lights: [],
    message: { from: "alice", to: "bob", name: ENCRYPTED_MESSAGE, detail: octets(run.message.length) },
    text: `The message reaches Bob: a version 6 PKESK to his subkey and a version 2 SEIPD, ${octets(run.message.length).replace(" B", " octets")} in all.` });

  const stop = (on: string, alert: string, why: string): ReplayStep => ({
    label: `✕ ${alert}`, actor: "bob", lights: [],
    text: `Bob stops at the ${on.toLowerCase()}: ${why}.`,
    failure: { message: on, from: "alice", by: "bob", alert, why },
  });

  for (let i = 0; i < run.read.length; i++) {
    const s = run.read[i];
    const next = run.read[i + 1];
    if (s.name === "ML-KEM-768 key share" && next?.name === "X25519 key share") {
      steps.push({ label: "both key shares", actor: "bob", lights: [],
        text: `Bob decapsulates the ML-KEM-768 ciphertext with ${reader} subkey and does X25519 with the ephemeral key the PKESK carries.` });
      i++;
      continue;
    }
    if (s.name === "Message key" && next?.name === "IV") {
      steps.push({ label: "message key and IV", actor: "bob", lights: ["message:bob"],
        text: "Bob derives the message key and IV with HKDF-SHA256, as Alice did." });
      i++;
      continue;
    }
    const checked = CHECKED.has(s.name);
    const lights = s.ok && s.name === "Session key" ? ["session:bob"] : s.ok && s.name === "Alice's signature" ? ["signature:bob"] : [];
    steps.push({ label: `${checked ? (s.ok ? "✓ " : "✗ ") : ""}${READ_LABEL[s.name] ?? s.name}`, actor: "bob", lights,
      ...(checked ? { check: { name: s.name, ok: s.ok } } : {}),
      text: `${s.name}: ${s.how}${checked ? (s.ok ? "; it passes" : "; it fails") : ""}${s.note ? ` (${s.note})` : ""}.` });
  }
  if (run.stopped === "Session key") {
    steps.push(stop(ENCRYPTED_MESSAGE, "no session key", "AES key wrap's integrity check refused the wrapped key, so the KEK is not the one Alice wrapped it with"));
    return steps;
  }
  if (run.stopped === "OCB chunks and final tag") {
    steps.push(stop(ENCRYPTED_MESSAGE, "no plaintext", "a tag did not authenticate, so the encrypted data is not what Alice sent"));
    return steps;
  }

  steps.push({ label: DETACHED_SIGNATURE, lights: [],
    message: { from: "alice", to: "bob", name: DETACHED_SIGNATURE, detail: octets(run.detached.length) },
    text: "Alice's detached signature over the same text reaches Bob: a text signature (0x01), signed apart from the message." });
  const c = run.detachedCheck;
  const withKey = run.tamper === "signer" ? "Carol's key" : "Alice's key";
  const against = run.tamper === "text" ? " against the text with an exclamation mark added" : "";
  steps.push({ label: `${c.eddsa ? "✓" : "✗"} The Ed25519 half`, actor: "bob", lights: [], check: { name: "The Ed25519 half", ok: c.eddsa },
    text: `Bob checks the Ed25519 half with ${withKey}${against}: ${c.eddsa ? "it passes" : "it fails"}.` });
  steps.push({ label: `${c.mldsa ? "✓" : "✗"} The ML-DSA-65 half`, actor: "bob", lights: [], check: { name: "The ML-DSA-65 half", ok: c.mldsa },
    text: `Bob checks the ML-DSA-65 half with ${withKey}${against}: ${c.mldsa ? "it passes" : "it fails"}.` });
  steps.push({ label: `${c.valid ? "✓" : "✗"} both halves`, actor: "bob", lights: [], check: { name: "The signature: both halves", ok: c.valid },
    text: `The signature: both halves. ${c.valid ? "It is valid: both halves pass" : "It is not valid: RFC 9980 section 5.2.3 asks both halves to pass"}`
      + `${c.left16 ? "" : "; the digest's left 16 bits do not match the packet's either"}.` });
  if (!c.valid) {
    steps.push(stop(DETACHED_SIGNATURE, "not valid",
      `${[!c.eddsa && "the Ed25519 half", !c.mldsa && "the ML-DSA-65 half"].filter(Boolean).join(" and ")} did not verify`));
  }
  return steps;
}
