/**
 * /ca's issuance log checkpoint as a C2SP signed note (mtcNote.ts): the bytes each signature covers are the ones
 * draft-09's cosigners sign, the note verifies with the CA's and both witnesses' keys, and each way of breaking it gets
 * the verdict golang.org/x/mod/sumdb/note gives (checked against x/mod and torchwood themselves in CI, row 4.4h.73).
 */
import { describe, expect, it } from "vitest";

import { encodeCosignedSubtree, oidName } from "./mtcCert";
import {
  base64,
  checkpointNote,
  checkpointText,
  cosignedSubtreeMessage,
  fromBase64,
  isValidName,
  keyHash,
  NOTE_TAMPERS,
  noteVerifier,
  openCheckpointNote,
  parseCheckpoint,
  parseVerifierKey,
  SIG_TYPE_MLDSA44,
  signatureLine,
  tamperNote,
  verifierKey,
  type NoteVerifier,
} from "./mtcNote";
import { advance, newWorld, type World } from "./mtcScenario";

function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 31 + i * 7 + 1) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}

function worldAt(hours: number, cosigners: "ML-DSA-44" | "ML-DSA-65" = "ML-DSA-44"): World {
  let w = newWorld("caAndOne", seeded(), cosigners);
  w = advance(w, hours);
  return w;
}

const w = worldAt(3);
const origin = oidName(w.issuer.logId);
const cp = w.issuer.checkpoint(w.now, [w.ca, ...w.witnesses]);
const note = checkpointNote(cp, origin, [w.ca, ...w.witnesses]);
const verifiers = [w.ca, ...w.witnesses].map((c) => noteVerifier(c)!) as NoteVerifier[];
const caName = oidName(w.ca.id);

describe("the note's parts", () => {
  it("signs the CosignedSubtree draft-09 section 5.3.2 defines, byte for byte", () => {
    for (const c of [w.ca, ...w.witnesses]) {
      const fromIds = encodeCosignedSubtree({ cosignerId: c.id, logId: w.issuer.logId, start: 0n, end: cp.treeSize, subtreeHash: cp.rootHash, timestamp: w.now });
      const fromNames = cosignedSubtreeMessage(oidName(c.id), w.now, origin, 0n, cp.treeSize, cp.rootHash);
      expect(base64(fromNames)).toBe(base64(fromIds));
    }
  });

  it("writes the checkpoint text of c2sp.org/tlog-checkpoint", () => {
    expect(origin).toBe("oid/1.3.6.1.4.1.32473.1.0.1");
    expect(note.startsWith(`${origin}\n${cp.treeSize}\n${base64(cp.rootHash)}\n\n`)).toBe(true);
    expect(checkpointText("o", 0n, new Uint8Array(32), ["e"])).toBe(`o\n0\n${base64(new Uint8Array(32))}\ne\n`);
  });

  it("gives each cosigner a key ID from SHA-256(name, newline, 0x06, public key) and a vkey that reads back", () => {
    for (const c of [w.ca, ...w.witnesses]) {
      const v = noteVerifier(c)!;
      expect(v.keyHash).toBe(keyHash(oidName(c.id), SIG_TYPE_MLDSA44, c.publicKey));
      const vkey = verifierKey(v.name, v.publicKey);
      expect(vkey).toMatch(/^oid\/1\.3\.6\.1\.4\.1\.32473\.[0-9.]+\+[0-9a-f]{8}\+[A-Za-z0-9+/]+=*$/);
      const back = parseVerifierKey(vkey)!;
      expect([back.name, back.keyHash, base64(back.publicKey)]).toEqual([v.name, v.keyHash, base64(v.publicKey)]);
      const wrongId = vkey.replace(/\+([0-9a-f]{8})\+/, (_, h: string) => `+${(parseInt(h, 16) ^ 1).toString(16).padStart(8, "0")}+`);
      expect(parseVerifierKey(wrongId)).toBeNull();
    }
  });

  it("has one line per cosigner, each a key ID, an eight-byte timestamp and a 2420-byte ML-DSA-44 signature", () => {
    const lines = note.slice(note.lastIndexOf("\n\n") + 2).split("\n").slice(0, -1);
    expect(lines).toHaveLength(3);
    for (const l of lines) {
      const sig = fromBase64(l.split(" ")[2])!;
      expect(sig.length).toBe(4 + 8 + 2420);
      expect(new DataView(sig.buffer, sig.byteOffset + 4).getBigUint64(0)).toBe(w.now);
    }
  });
});

describe("a relying party that knows the CA and both witnesses", () => {
  it("verifies all three", () => {
    const r = openCheckpointNote(note, verifiers);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.verified.map((s) => s.name)).toEqual([caName, ...w.witnesses.map((c) => oidName(c.id))]);
    expect(r.verified.every((s) => s.timestamp === w.now)).toBe(true);
    expect(r.checkpoint.treeSize).toBe(cp.treeSize);
    expect(r.unverified).toEqual([]);
  });

  it("sets aside a line from a key it does not know, and drops a repeated line", () => {
    const stranger = signatureLine("example.com/stranger", 0x01020304, new Uint8Array(40));
    const firstLine = note.slice(note.lastIndexOf("\n\n") + 2).split("\n")[0] + "\n";
    const r = openCheckpointNote(note + stranger + stranger + firstLine, verifiers);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.unverified).toEqual([{ name: "example.com/stranger", keyHash: 0x01020304 }]);
    expect(r.verified).toHaveLength(3);
  });
});

describe("each way of breaking it", () => {
  it.each(NOTE_TAMPERS.map((t) => [t.id, t] as const))("%s", (_id, t) => {
    const r = openCheckpointNote(tamperNote(note, t.id, caName), verifiers);
    if (t.error === "accepted without the CA") {
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.verified.map((s) => s.name)).not.toContain(caName);
    } else {
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error).toBe(t.error);
    }
  });

  it("refuses a signature line whose base64 is not canonical, as c2sp.org/signed-note asks", () => {
    const lines = note.slice(note.lastIndexOf("\n\n") + 2).split("\n").slice(0, -1);
    const b64 = lines[0].split(" ")[2];
    // 2432 bytes leave two spare bits in the last character before the padding; set one.
    const pad = b64.indexOf("=");
    const last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".indexOf(b64[pad - 1]);
    const loose = b64.slice(0, pad - 1) + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[last | 1] + b64.slice(pad);
    expect(loose).not.toBe(b64);
    const broken = note.replace(b64, loose);
    const r = openCheckpointNote(broken, verifiers);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toBe("malformed note");
  });
});

describe("the reader's own checks", () => {
  it("parses a checkpoint as x/mod does, refusing a padded size, a short hash and an empty extension line", () => {
    const h = base64(new Uint8Array(32));
    expect(parseCheckpoint(`o\n5\n${h}\n`)?.treeSize).toBe(5n);
    expect(parseCheckpoint(`o\n05\n${h}\n`)).toBeNull();
    expect(parseCheckpoint(`o\n5\n${base64(new Uint8Array(31))}\n`)).toBeNull();
    expect(parseCheckpoint(`o\n5\n${h}\n\nx\n`)).toBeNull();
    expect(parseCheckpoint(`o\n5\n${h}`)).toBeNull();
  });

  it("knows a key name has no space and no plus sign", () => {
    expect(isValidName("oid/1.3.6.1.4.1.32473.1")).toBe(true);
    for (const n of ["", "a b", "a+b", "a b", "a b"]) expect(isValidName(n)).toBe(false);
  });

  it("leaves out cosigners of ML-DSA-65, which have no note signature type", () => {
    const w65 = worldAt(1, "ML-DSA-65");
    const cp65 = w65.issuer.checkpoint(w65.now, [w65.ca, ...w65.witnesses]);
    const n65 = checkpointNote(cp65, oidName(w65.issuer.logId), [w65.ca, ...w65.witnesses]);
    expect(n65.endsWith("\n\n")).toBe(true);
    expect(noteVerifier(w65.ca)).toBeNull();
    const r = openCheckpointNote(n65, []);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toBe("malformed note");
  });
});
