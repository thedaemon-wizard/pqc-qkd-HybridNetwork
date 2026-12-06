/**
 * /ca's reader of checkpoint notes (mtcNote.ts) reads the notes golang.org/x/mod/sumdb/note and filippo.io/torchwood
 * v0.10.0 sign over /ca's own checkpoint, in the CI job `enterprise-pki` (tools/c2sp-note sign, checklist row 4.4h.73):
 * each verifies with the vkey its signer wrote, and not with a byte of its signature changed. Without MTC_NOTE_GO_DIR
 * the file is skipped.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { base64, fromBase64, openCheckpointNote, parseVerifierKey } from "./mtcNote";

const DIR = process.env.MTC_NOTE_GO_DIR;
const strict = new TextDecoder("utf-8", { fatal: true });

describe.skipIf(!DIR)("notes Go signed over /ca's checkpoint", () => {
  it.each([["xmod", "oid/1.3.6.1.4.1.32473.900.8"], ["torchwood", "oid/1.3.6.1.4.1.32473.900.9"]])("%s", (who, name) => {
    const note = strict.decode(readFileSync(join(DIR!, `${who}.note`)));
    const v = parseVerifierKey(readFileSync(join(DIR!, `${who}.vkey`), "utf8").trim());
    expect(v?.name).toBe(name);
    const r = openCheckpointNote(note, [v!]);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.verified.map((s) => s.name)).toEqual([name]);

    const line = note.slice(note.lastIndexOf("\n\n") + 2).trimEnd();
    const b64 = line.split(" ")[2];
    const sig = fromBase64(b64)!;
    sig[sig.length - 1] ^= 1;
    const broken = openCheckpointNote(note.replace(b64, base64(sig)), [v!]);
    expect(broken.ok).toBe(false);
    if (!broken.ok) expect(broken.error).toBe("invalid signature");
  });
});
