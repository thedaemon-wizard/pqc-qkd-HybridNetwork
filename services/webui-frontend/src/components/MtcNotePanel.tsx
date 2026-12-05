import { useMemo, useState } from "react";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { downloadText } from "../lib/exporters";
import { oidName } from "../lib/pki/mtcCert";
import {
  checkpointNote, NOTE_TAMPERS, noteVerifier, openCheckpointNote, tamperNote, verifierKey,
  type NoteResult, type NoteTamperId, type NoteVerifier,
} from "../lib/pki/mtcNote";
import type { World } from "../lib/pki/mtcScenario";

/**
 * The issuance log's checkpoint as a C2SP signed note (lib/pki/mtcNote.ts): the note c2sp.org/mtc-tlog asks each
 * issuance log to serve, signed by the CA cosigner and the two witnesses with ML-DSA-44 checkpoint cosignatures (type
 * 0x06), the verifier keys a relying party is configured with, and what a reader with golang.org/x/mod/sumdb/note's
 * rules makes of the note as it is and broken each way. Nothing is fetched: the note is made from the section's world.
 * Checklist rows 4.4h.73 (CI: x/mod and torchwood) and 4.4h.74 (on the demo).
 */

const text = { fontSize: 12, color: colors.textSec };
const mono = { fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 11, color: colors.textPri, margin: 0 };
const SHOWN = 72;

/** The note as shown: the checkpoint text in full, each signature line cut after SHOWN characters of its base64. */
export function shownNote(note: string): string {
  const split = note.lastIndexOf("\n\n");
  if (split < 0) return note;
  const sigs = note.slice(split + 2).split("\n").slice(0, -1).map((l) => {
    const space = l.lastIndexOf(" ");
    const b64 = l.slice(space + 1);
    return b64.length > SHOWN ? `${l.slice(0, space + 1)}${b64.slice(0, SHOWN)}… (${b64.length} characters)` : l;
  });
  return `${note.slice(0, split + 1)}\n${sigs.join("\n")}\n`;
}

/** What the relying party makes of a note: x/mod's verdict, then c2sp.org/mtc-tlog's need for the CA's signature. */
export function verdictText(r: NoteResult, caName: string, names: Map<string, string>): { accepted: boolean; text: string } {
  if (!r.ok) {
    const why = r.error === "invalid signature" ? r.detail
      : r.error === "unverified note" ? "no signature from a key it knows (each line names a key ID it is not configured with)"
        : `the note does not parse (${r.detail})`;
    return { accepted: false, text: `Refused, ${r.error}: ${why}.` };
  }
  const who = r.verified.map((s) => names.get(s.name) ?? s.name).join(", ");
  const set = r.unverified.length ? `, and ${r.unverified.length} line${r.unverified.length > 1 ? "s" : ""} from a key it does not know set aside` : "";
  if (!r.verified.some((s) => s.name === caName)) {
    return { accepted: false, text: `x/mod's reader accepts it, with ${who}${set}; but c2sp.org/mtc-tlog asks an issuance log's checkpoint to carry its CA cosigner's signature, and none verifies: refused.` };
  }
  return { accepted: true, text: `Accepted: ${r.verified.length} signature${r.verified.length > 1 ? "s" : ""} verify, ${who}${set}.` };
}

export default function MtcNotePanel({ world }: { world: World }) {
  const [tamper, setTamper] = useState<NoteTamperId | null>(null);
  const made = useMemo(() => {
    const cosigners = [world.ca, ...world.witnesses];
    if (world.cosigners !== "ML-DSA-44") return null;
    const note = checkpointNote(world.issuer.checkpoint(world.now, cosigners), oidName(world.issuer.logId), cosigners);
    const verifiers = cosigners.map((c) => noteVerifier(c)!) as NoteVerifier[];
    const names = new Map<string, string>([[oidName(world.ca.id), "the CA"], ...world.witnesses.map((w, i): [string, string] => [oidName(w.id), `witness ${i + 1}`])]);
    return { note, verifiers, names, caName: oidName(world.ca.id) };
  }, [world]);

  if (!made) {
    return (
      <Panel title="The log's checkpoint as a signed note" style={{ marginBottom: 12 }}>
        <p style={{ ...text, margin: 0 }}>
          c2sp.org/signed-note gives a checkpoint cosignature type (0x06) to ML-DSA-44 only, and the cosigners above sign with
          {" "}{world.cosigners}: their checkpoints have no note signature. Choose ML-DSA-44 to see the note.
        </p>
      </Panel>
    );
  }
  const shown = tamper ? tamperNote(made.note, tamper, made.caName) : made.note;
  const verdict = verdictText(openCheckpointNote(shown, made.verifiers), made.caName, made.names);
  const expected = tamper ? NOTE_TAMPERS.find((t) => t.id === tamper)!.error : null;
  return (
    <Panel title="The log's checkpoint as a signed note" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        c2sp.org/mtc-tlog asks each issuance log to serve its checkpoint as a signed note (c2sp.org/tlog-checkpoint and
        c2sp.org/signed-note): the log origin, the tree size and the root hash, a blank line, then one line per cosigner, its
        name and the base64 of a key ID, the time it signed and an ML-DSA-44 signature over the same CosignedSubtree the
        certificates&apos; cosignatures use (c2sp.org/tlog-cosignature, type 0x06). The note below is the CA&apos;s log as it
        stands, signed now by the CA and the two witnesses; the relying party is configured with their three verifier keys
        and reads it with the rules of golang.org/x/mod/sumdb/note, the reader Go&apos;s go command checks sum.golang.org with.
      </p>
      <ScrollRegion aria-label="The checkpoint note">
        <pre data-mtc-note style={mono}>{shownNote(shown)}</pre>
      </ScrollRegion>
      <p data-mtc-note-verdict style={{ ...text, color: verdict.accepted ? colors.success : colors.danger, marginBottom: 4 }}>
        {verdict.text}{expected ? ` (expected: ${expected})` : ""}
      </p>
      <details style={{ ...text, marginBottom: 8 }}>
        <summary>The relying party&apos;s three verifier keys (name+key ID+base64 of 0x06 and the public key)</summary>
        <ScrollRegion aria-label="The verifier keys">
          <pre style={mono}>{made.verifiers.map((v) => verifierKey(v.name, v.publicKey).replace(/\+([A-Za-z0-9+/]{48})[A-Za-z0-9+/=]+$/, "+$1…")).join("\n")}</pre>
        </ScrollRegion>
      </details>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
        {NOTE_TAMPERS.map((t) => (
          <Button key={t.id} variant={tamper === t.id ? "primary" : "secondary"} onClick={() => setTamper(t.id)}>{t.label}</Button>
        ))}
        <Button variant="ghost" onClick={() => setTamper(null)} disabled={!tamper}>Put the note back</Button>
        <Button variant="ghost" onClick={() => downloadText("ca-mtc-checkpoint", "txt", shown)}>Save the note as text</Button>
      </div>
      <p style={{ ...text, marginBottom: 0 }}>
        In CI, golang.org/x/mod/sumdb/note (at dd05bf97a6a5) and filippo.io/torchwood v0.10.0 give each of these the same
        verdict, torchwood verifies the subtree cosignatures the site&apos;s standalone certificates carry, and this page
        verifies notes each of them signs over the same checkpoint (row 4.4h.73). One difference is recorded, not hidden: a
        signature line whose base64 sets a spare bit, which this page refuses as c2sp.org/signed-note asks of a decoder, and
        x/mod reads.
      </p>
    </Panel>
  );
}
