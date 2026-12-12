/**
 * What the OpenPGP lab's code makes, written out for Bouncy Castle 1.87 to read in the CI job enterprise-pki
 * (tools/enterprise-pki/PgpAgrees.java, checklist row 4.4i.6): Alice's, Bob's and Carol's certificates, Alice's and
 * Bob's transferable secret keys, Alice's message to Bob and her detached signature over the same text, and the
 * message and the signature broken each way lab.ts breaks them; with expect.json, the fingerprints and the session
 * key the page's code used, for Bouncy Castle to compare, and the session key of each broken message (each run makes
 * its own), for sq (tools/sequoia/sq_agrees.py, row 4.4i.11) to give outright. Skipped unless PGP_EXPORT_DIR is set.
 *
 * The keys are made here from fresh random bytes, for this run only; nothing else uses them.
 */
import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { hex } from "../pki/der";
import { PGP_TAMPERS, runPgp } from "./lab";
import { armor, makeCompositeKey, transferable } from "./write";

const DIR = process.env.PGP_EXPORT_DIR;
const random = (n: number) => new Uint8Array(randomBytes(n));
/** RFC 9580 section 6.2's header for a transferable secret key; \x20 is the space, which scripts/secret_scan.sh needs apart. */
const SECRET_ARMOR = "PRIVATE\x20KEY BLOCK";

describe.skipIf(!DIR)("the OpenPGP lab's objects, written for Bouncy Castle 1.87", () => {
  it("writes the keys, the message, the detached signature, and each broken one", () => {
    const out = join(DIR!, "pgp");
    mkdirSync(out, { recursive: true });
    const created = Math.floor(Date.now() / 1000);
    const text = "Testing\nfrom the OpenPGP lab\n";
    const keys = { alice: makeCompositeKey(random, created), bob: makeCompositeKey(random, created), carol: makeCompositeKey(random, created) };
    for (const [name, key] of Object.entries(keys)) {
      const t = transferable(key, random);
      writeFileSync(join(out, `${name}.cert.asc`), armor("PUBLIC KEY BLOCK", t.certificate));
      if (name !== "carol") writeFileSync(join(out, `${name}.key.asc`), armor(SECRET_ARMOR, t.secretKey));
    }
    const good = runPgp(random, text, created, null, keys);
    expect(good.stopped).toBeUndefined();
    writeFileSync(join(out, "text.txt"), text);
    writeFileSync(join(out, "message.asc"), armor("MESSAGE", good.message));
    writeFileSync(join(out, "detached.asc"), armor("SIGNATURE", good.detached));

    const broken: string[] = [];
    const brokenSessionKeys: Record<string, string> = {};
    for (const t of PGP_TAMPERS) {
      // Reading with another key, checking with another key or against another text: Bouncy Castle does each itself.
      if (t.id === "recipient" || t.id === "signer" || t.id === "text") continue;
      const r = runPgp(random, text, created, t.id, keys);
      const file = t.on === "message" ? `broken-message-${t.id}.asc` : `broken-detached-${t.id}.asc`;
      writeFileSync(join(out, file), t.on === "message" ? armor("MESSAGE", r.message) : armor("SIGNATURE", r.detached));
      broken.push(file);
      if (t.on === "message") brokenSessionKeys[file] = hex(r.sent.sessionKey);
    }
    expect(broken).toHaveLength(7);

    writeFileSync(join(out, "expect.json"), JSON.stringify({
      text,
      alice: { primary: hex(keys.alice.primary.fingerprint), subkey: hex(keys.alice.sub.fingerprint) },
      bob: { primary: hex(keys.bob.primary.fingerprint), subkey: hex(keys.bob.sub.fingerprint) },
      carol: { primary: hex(keys.carol.primary.fingerprint) },
      session_key: hex(good.sent.sessionKey),
      broken,
      broken_session_keys: brokenSessionKeys,
    }, null, 2));
  });
});
