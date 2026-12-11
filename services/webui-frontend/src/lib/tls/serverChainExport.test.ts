/**
 * A /pki chain for another implementation's TLS 1.3 server to serve (the CI job wolfssl, checklist row 4.4g.30). With
 * TLS_CHAIN_EXPORT_DIR set, /pki's library makes an ML-DSA-65 root over an ML-DSA-87 end entity, the end entity's key
 * from a seed this file keeps, and writes there:
 * - served.pem: the end entity, then the root, the order a server sends them in its Certificate message;
 * - served.key: the end entity's private key, PKCS #8 in RFC 9881 section 6's seed form (the 32-byte seed in [0]);
 * - other.pem: another such chain, which no server is given, for the check that must fail at the certificate.
 * The page's own reader takes the key back first: its seed gives the end entity's public key, so the server is given
 * the key its certificate certifies. Without TLS_CHAIN_EXPORT_DIR the file is skipped.
 */
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeMlDsaChain } from "../pki/build";
import { equalBytes, integer, octetString, oid, seq, tlv, toPem } from "../pki/der";
import { checkPrivateKey, ML_DSA, readPrivateKeyInfo } from "../pki/mldsaKeys";

const OUT = process.env.TLS_CHAIN_EXPORT_DIR;
const ML_DSA_87 = ML_DSA["2.16.840.1.101.3.4.3.19"];

describe.skipIf(!OUT)("a /pki chain for a TLS server, written out", () => {
  it("writes an ML-DSA-65 root over an ML-DSA-87 end entity, the end entity's key in the seed form, and another chain", () => {
    rmSync(OUT!, { recursive: true, force: true });
    mkdirSync(OUT!, { recursive: true });
    // makeMlDsaChain draws the root's 32-byte seed, then the end entity's, then the serial numbers: the second draw is
    // the end entity's seed, which the check below holds to the certificate's key.
    const draws: Uint8Array[] = [];
    const random = (n: number) => { const b = crypto.getRandomValues(new Uint8Array(n)); draws.push(b); return b; };
    const chain = makeMlDsaChain("ML-DSA-65", "ML-DSA-87", new Date(), random);
    const seed = draws[1];
    expect(seed).toHaveLength(32);
    expect(equalBytes(ML_DSA_87.impl.keygen(seed).publicKey, chain.leaf.cert.publicKey)).toBe(true);

    const key = seq(integer(0), seq(oid(ML_DSA_87.oid)), octetString(tlv(0x80, seed)));
    const read = readPrivateKeyInfo(key);
    expect([read.set.name, read.form]).toEqual(["ML-DSA-87", "seed"]);
    const checked = checkPrivateKey(read, chain.leaf.cert.publicKey);
    expect(checked.checks.filter((c) => !c.ok)).toEqual([]);

    const other = makeMlDsaChain("ML-DSA-65", "ML-DSA-87");
    writeFileSync(join(OUT!, "served.pem"), toPem("CERTIFICATE", chain.leaf.der) + toPem("CERTIFICATE", chain.root.der));
    writeFileSync(join(OUT!, "served.key"), toPem("PRIVATE\x20KEY", key));
    writeFileSync(join(OUT!, "other.pem"), toPem("CERTIFICATE", other.leaf.der) + toPem("CERTIFICATE", other.root.der));
  });
});
