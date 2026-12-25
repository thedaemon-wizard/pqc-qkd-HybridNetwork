/**
 * /ca's checkpoint note panel (MtcNotePanel.tsx) as the server renders it, and the words it puts on each verdict: the
 * note in full but for the signature lines' base64, accepted with the CA's and both witnesses' signatures, and each
 * way of breaking it refused, the CA's line with another key ID included (c2sp.org/mtc-tlog's need for the CA's
 * signature). Checklist row 4.4h.73. Below it, the dated copy of sum.golang.org's checkpoint (row 4.4h.126).
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { oidName } from "../lib/pki/mtcCert";
import { checkpointNote, NOTE_TAMPERS, noteVerifier, openCheckpointNote, tamperNote, type NoteVerifier } from "../lib/pki/mtcNote";
import { advance, newWorld } from "../lib/pki/mtcScenario";
import MtcNotePanel, { GoCheckpoint, shownNote, verdictText } from "./MtcNotePanel";

function seeded(): (n: number) => Uint8Array {
  let k = 0;
  return (n) => Uint8Array.from({ length: n }, (_, i) => (k * 31 + i * 7 + 1) & 0xff).map((b, i) => (i === 0 ? (k++, b) : b));
}
const shown = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");

const w = advance(newWorld("caAndOne", seeded(), "ML-DSA-44"), 2);
const cosigners = [w.ca, ...w.witnesses];
const caName = oidName(w.ca.id);
const note = checkpointNote(w.issuer.checkpoint(w.now, cosigners), oidName(w.issuer.logId), cosigners);
const verifiers = cosigners.map((c) => noteVerifier(c)!) as NoteVerifier[];
const names = new Map<string, string>([[caName, "the CA"], [oidName(w.witnesses[0].id), "witness 1"], [oidName(w.witnesses[1].id), "witness 2"]]);

describe("the panel, as it opens", () => {
  const html = renderToStaticMarkup(createElement(MtcNotePanel, { world: w }));
  const page = shown(html);

  it("names the C2SP documents and shows the checkpoint text and three signature lines", () => {
    for (const s of ["c2sp.org/mtc-tlog", "c2sp.org/tlog-checkpoint", "c2sp.org/signed-note", "c2sp.org/tlog-cosignature", "type 0x06",
      "golang.org/x/mod/sumdb/note", "filippo.io/torchwood v0.11.0", "row 4.4h.73"]) expect(page).toContain(s);
    expect(page).toContain("oid/1.3.6.1.4.1.32473.1.0.1");
    expect((html.match(/— oid\/1\.3\.6\.1\.4\.1\.32473\./g) ?? []).length).toBe(3);
    expect(page).toContain("Accepted: 3 signatures verify, the CA, witness 1, witness 2.");
  });

  it("offers each way of breaking it, and putting it back", () => {
    for (const t of NOTE_TAMPERS) expect(page).toContain(t.label);
    expect(page).toContain("Put the note back");
    expect(page).toContain("Save the note as text");
  });

  it("says there is no note for cosigners of ML-DSA-65", () => {
    const w65 = advance(newWorld("caAndOne", seeded(), "ML-DSA-65"), 1);
    const p = shown(renderToStaticMarkup(createElement(MtcNotePanel, { world: w65 })));
    expect(p).toContain("gives a checkpoint cosignature type (0x06) to ML-DSA-44 only");
    expect(p).toContain("ML-DSA-65");
    expect(p).not.toContain("Put the note back");
  });
});

describe("the real checkpoint, from Go's checksum database", () => {
  it("is offered in the panel, for either set of cosigners, and not loaded until asked", () => {
    for (const set of ["ML-DSA-44", "ML-DSA-65"] as const) {
      const p = shown(renderToStaticMarkup(createElement(MtcNotePanel, { world: advance(newWorld("caAndOne", seeded(), set), 1) })));
      expect(p).toContain("a copy of the checkpoint served at 2026-12-25 13:53:23 UTC, and the log has grown since");
      expect(p).toContain("Load the copy of 25 December 2026");
      expect(p).not.toContain("go.sum database tree");
    }
  });

  it("shows, once loaded, both keys' verdicts and what the ML-DSA-44 signature covers", () => {
    const p = shown(renderToStaticMarkup(createElement(GoCheckpoint, { open: true })));
    expect(p).toContain("go.sum database tree 74850207 ozpTFQ2g8aX/+bA2T/QP9GGnnxYEy0VnzWFfEbGvbHY=");
    expect(p).toContain("ML-DSA-44: verifies, signed at 2026-12-25 13:53:18 UTC");
    expect(p).toContain("Ed25519: verifies");
    expect(p).toContain("Both keys pass, as the go command requires.");
    expect(p).toContain("Change one digit of the tree size");
    expect(p).toContain("it does not cover any module's checksum");
  });
});

describe("the words on each verdict", () => {
  it.each(NOTE_TAMPERS.map((t) => [t.id, t] as const))("%s", (_id, t) => {
    const v = verdictText(openCheckpointNote(tamperNote(note, t.id, caName), verifiers), caName, names);
    expect(v.accepted).toBe(false);
    if (t.id === "keyid") expect(v.text).toContain("asks an issuance log's checkpoint to carry its CA cosigner's signature");
    else expect(v.text).toMatch(new RegExp(`^Refused, ${t.error}:`));
  });

  it("shows each signature line's base64 cut, with its length", () => {
    const s = shownNote(note);
    expect(s.startsWith(note.slice(0, note.lastIndexOf("\n\n") + 2))).toBe(true);
    // A key ID, a timestamp and an ML-DSA-44 signature: 4 + 8 + 2420 = 2432 bytes, 3244 characters of base64.
    expect(s).toContain(`… (${Math.ceil((4 + 8 + 2420) / 3) * 4} characters)`);
  });
});
