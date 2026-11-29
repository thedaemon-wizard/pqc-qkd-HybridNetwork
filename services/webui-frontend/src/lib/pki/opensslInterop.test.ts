/**
 * /pki's checks and OpenSSL 3.5 agree on ML-DSA chains, both ways.
 *
 * - A chain OpenSSL made (an ML-DSA-65 root over an ML-DSA-44 server certificate,
 *   with SHA-1 key identifiers, as OpenSSL makes them) passes every check of /pki.
 *   The two in fixtures/ were made with OpenSSL 3.5.8 on 2026-11-29; with
 *   OPENSSL_CHAIN_DIR set, the pair the TLS demo's image made in CI is checked too.
 * - With PKI_EXPORT_DIR set, the chains /pki makes are written there as PEM, for
 *   OpenSSL 3.5 in the TLS demo's image to verify (CI job `tls-demo`).
 */
import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pemBlocks, toPem } from "./der";
import { checkChain, makeMlDsaChain, SET_NAMES } from "./build";
import { readCertificate, type Certificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const pem = (path: string): Certificate => readCertificate(pemBlocks(readFileSync(path, "utf8"), "CERTIFICATE")[0]);
const failed = (root: Certificate, leaf: Certificate) =>
  Object.fromEntries(checkChain(root, leaf, new Date(leaf.notBefore.getTime() + 86_400_000))
    .map((r) => [r.which, r.checks.filter((c) => !c.ok).map((c) => c.name)]));

describe("a chain OpenSSL 3.5 made", () => {
  const dirs = [join(HERE, "fixtures"), process.env.OPENSSL_CHAIN_DIR].filter((d): d is string => !!d);

  it.each(dirs.map((d) => [d] as const))("passes every check of /pki: %s", (dir) => {
    const name = dir.endsWith("fixtures") ? "openssl-3.5.8-" : "";
    const root = pem(join(dir, `${name}root.pem`));
    const leaf = pem(join(dir, `${name}server.pem`));
    expect(failed(root, leaf)).toEqual({ root: [], "end entity": [] });
    expect([root.spkiOid, leaf.spkiOid]).toEqual(["2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.17"]);
  });
});

describe("the chains /pki makes, for OpenSSL", () => {
  const out = process.env.PKI_EXPORT_DIR;

  it.each(SET_NAMES.flatMap((r) => SET_NAMES.map((l) => [r, l] as const)))("a %s root over a %s end entity passes /pki's own checks", (r, l) => {
    const chain = makeMlDsaChain(r, l);
    expect(failed(chain.root.cert, chain.leaf.cert)).toEqual({ root: [], "end entity": [] });
    if (out) {
      if (!existsSync(out)) mkdirSync(out, { recursive: true });
      const stem = join(out, `${r}-over-${l}`.toLowerCase());
      writeFileSync(`${stem}-root.pem`, toPem("CERTIFICATE", chain.root.der));
      writeFileSync(`${stem}-leaf.pem`, toPem("CERTIFICATE", chain.leaf.der));
    }
  });
});
