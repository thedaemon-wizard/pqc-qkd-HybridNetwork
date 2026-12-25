/**
 * /ca's issuance log checkpoint as a C2SP signed note, written out for golang.org/x/mod/sumdb/note and
 * filippo.io/torchwood v0.11.0 in the CI job `enterprise-pki` (tools/c2sp-note, checklist row 4.4h.73).
 *
 * With PKI_EXPORT_DIR set, this writes under enterprise-pki/mtc-note/:
 * - vkeys.txt: the verifier keys of the CA cosigner and the two witnesses, the CA's first;
 * - checkpoint.note, the checkpoint a world three hours on signs at its clock, and <case>.note, it broken each way the
 *   page offers and one more: cases.tsv gives each case its file, the verdict /ca's reader gives ("ok:" and the names it
 *   verified, in order, or the error), and, in a fourth column, a known difference: "lenient-base64", a signature line
 *   whose base64 sets a spare bit, which /ca refuses as c2sp.org/signed-note asks of a decoder (RFC 4648 section 3.5)
 *   and x/mod, decoding with Go's default encoding, reads;
 * - subtrees.tsv: the subtree cosignatures the site's standalone certificates carry, each as the note signature line
 *   tlog-cosignature makes of it (key ID, a zero timestamp, the signature): the log origin, start, end, the subtree's
 *   hash in base64, the cosigner's name, its vkey, and the line's base64.
 * Each note is first read by /ca's reader, as mtcNote.test.ts does. Without PKI_EXPORT_DIR the file is skipped.
 *
 * Under enterprise-pki/go-checkpoint/ (row 4.4h.126) it writes the dated copy of sum.golang.org's checkpoint, as served
 * and changed four ways, with keys.tsv (each of the page's two keys: its label and its vkey) and cases.tsv (the case,
 * its file, the key's label, and the verdict /ca's reader gives with that key alone).
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { decode } from "./der";
import { changeOneDigit, GO_CHECKPOINT, GO_KEYS, readWithGoKeys } from "./goSumDb";
import { decodeMtcProof, oidName } from "./mtcCert";
import {
  base64, checkpointNote, cosignatureBytes, fromBase64, keyHash, NOTE_TAMPERS, noteVerifier, openCheckpointNote, SIG_TYPE_MLDSA44, tamperNote, verifierKey,
  type NoteResult, type NoteVerifier,
} from "./mtcNote";
import { advance, newWorld } from "./mtcScenario";

const OUT = process.env.PKI_EXPORT_DIR;

function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 31 + i * 7 + 1) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}

const said = (r: NoteResult) => (r.ok ? `ok:${r.verified.map((s) => s.name).join(",")}` : r.error);

describe.skipIf(!OUT)("/ca's checkpoint notes, written out", () => {
  it("writes the notes, the verdicts /ca's reader gives, and the subtree cosignatures", () => {
    const dir = join(OUT!, "enterprise-pki", "mtc-note");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });

    const w = advance(newWorld("caAndOne", seeded(), "ML-DSA-44"), 3);
    const cosigners = [w.ca, ...w.witnesses];
    const origin = oidName(w.issuer.logId);
    const note = checkpointNote(w.issuer.checkpoint(w.now, cosigners), origin, cosigners);
    const verifiers = cosigners.map((c) => noteVerifier(c)!) as NoteVerifier[];
    writeFileSync(join(dir, "vkeys.txt"), verifiers.map((v) => `${verifierKey(v.name, v.publicKey)}\n`).join(""));

    const cases: string[] = [];
    const add = (id: string, text: string, diff = "") => {
      const file = `${id}.note`;
      writeFileSync(join(dir, file), text);
      cases.push([id, file, said(openCheckpointNote(text, verifiers)), diff].join("\t").replace(/\t$/, ""));
    };
    add("checkpoint", note);
    expect(said(openCheckpointNote(note, verifiers))).toBe(`ok:${verifiers.map((v) => v.name).join(",")}`);
    for (const t of NOTE_TAMPERS) add(`broken-${t.id}`, tamperNote(note, t.id, oidName(w.ca.id)));

    // The known difference: one spare bit set in the base64 of the CA's line.
    const sigs = note.slice(note.lastIndexOf("\n\n") + 2);
    const b64 = sigs.split("\n")[0].split(" ")[2];
    const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const pad = b64.indexOf("=");
    const loose = b64.slice(0, pad - 1) + ALPHA[ALPHA.indexOf(b64[pad - 1]) | 1] + b64.slice(pad);
    expect(loose).not.toBe(b64);
    add("lenient-base64", note.replace(b64, loose), "lenient-base64");
    expect(cases.at(-1)).toMatch(/\tmalformed note\tlenient-base64$/);
    writeFileSync(join(dir, "cases.tsv"), cases.map((c) => `${c}\n`).join(""));

    // The subtree cosignatures the site's standalone certificates carry.
    const subtrees: string[] = [];
    for (const s of w.site) {
      const proof = decodeMtcProof(decode(s.standalone).children[2].value.subarray(1));
      const hash = w.issuer.hash(proof.start, proof.end);
      for (const sig of proof.signatures) {
        const c = cosigners.find((k) => base64(k.id) === base64(sig.cosignerId))!;
        const name = oidName(c.id);
        const id = new Uint8Array(4);
        new DataView(id.buffer).setUint32(0, keyHash(name, SIG_TYPE_MLDSA44, c.publicKey));
        const line = base64(new Uint8Array([...id, ...cosignatureBytes(0n, sig.signature)]));
        subtrees.push([origin, proof.start, proof.end, base64(hash), name, verifierKey(name, c.publicKey), line].join("\t"));
      }
    }
    expect(subtrees.length).toBeGreaterThan(0);
    writeFileSync(join(dir, "subtrees.tsv"), subtrees.map((s) => `${s}\n`).join(""));
  });

  it("writes the copy of sum.golang.org's checkpoint, and the verdicts /ca's reader gives with each of Go's keys", () => {
    const dir = join(OUT!, "enterprise-pki", "go-checkpoint");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "keys.tsv"), GO_KEYS.map((k) => `${k.label}\t${k.vkey}\n`).join(""));
    /** One bit of byte `at` flipped in the signature line `line` (0: Ed25519, 1: ML-DSA-44; a key ID, then the signature). */
    const flip = (line: number, at: number) => {
      const b64 = GO_CHECKPOINT.trimEnd().split("\n").slice(-2)[line].split(" ")[2];
      const b = fromBase64(b64)!;
      b[at] ^= 1;
      return GO_CHECKPOINT.replace(b64, base64(b));
    };
    const notes = {
      "as-served": GO_CHECKPOINT, "one-digit": changeOneDigit(GO_CHECKPOINT), "ed25519-byte": flip(0, 30), "mldsa-byte": flip(1, 600),
      "mldsa-time": flip(1, 11),
    };
    const cases = Object.entries(notes).flatMap(([id, note]) => {
      writeFileSync(join(dir, `${id}.note`), note);
      return readWithGoKeys(note).map(({ label, result }) => [id, `${id}.note`, label, said(result)].join("\t"));
    });
    expect(cases.filter((c) => c.endsWith("\tok:sum.golang.org"))).toHaveLength(5);
    writeFileSync(join(dir, "cases.tsv"), cases.map((c) => `${c}\n`).join(""));
  });
});
