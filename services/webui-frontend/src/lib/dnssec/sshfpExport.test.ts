/**
 * The SSHFP records the DNSSEC lab makes of SSH host keys, written out for OpenSSH's ssh-keygen -r to print its own in the
 * CI job `ssh-mldsa` (checklist row 4.4j.13; tools/ssh-mldsa/sshfp_agrees.py): two host keys the lab makes, and the two
 * example keys of draft-ietf-sshm-composite-sigs-04, each a public key file, with records.tsv giving for each its file,
 * its algorithm and the lab's record. Skipped unless SSHFP_EXPORT_DIR is set.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { SSH_COMPOSITE_EXAMPLES } from "../pki/vectors/sshCompositeSigsDraft04";
import { HOST_KEY_NAMES, makeHostKey, publicKeyLine, SSH_HOST, sshfpOf, type HostKey } from "./sshfp";
import { fromBase64, presentRdata } from "./wire";

const DIR = process.env.SSHFP_EXPORT_DIR;

describe.skipIf(!DIR)("the lab's SSHFP records, for ssh-keygen -r", () => {
  it("writes four public keys and their records", () => {
    mkdirSync(DIR!, { recursive: true });
    const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
    const keys: [string, HostKey][] = [
      ...HOST_KEY_NAMES.map((n): [string, HostKey] => [`lab-${n}`, makeHostKey(n, random)]),
      ...SSH_COMPOSITE_EXAMPLES.map((x): [string, HostKey] => [`draft-${x.name}`, { name: x.name, blob: fromBase64(x.publicKey) }]),
    ];
    for (const [id, key] of keys) writeFileSync(join(DIR!, `${id}.pub`), `${publicKeyLine(key)} ${id}\n`);
    writeFileSync(join(DIR!, "records.tsv"), keys.map(([id, key]) =>
      `${id}\t${key.name}\t${SSH_HOST} IN SSHFP ${presentRdata(sshfpOf(key))}\n`).join(""));
    expect(keys).toHaveLength(4);
  });
});
