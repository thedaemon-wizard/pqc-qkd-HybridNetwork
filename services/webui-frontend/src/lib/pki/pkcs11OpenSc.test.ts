/**
 * OpenSC 0.27.1's pkcs11-tool (OpenSC/OpenSC, LGPL-2.1-or-later, CI only), a command-line client of any PKCS#11 module,
 * against the two PKCS#11 3.2 software tokens /ca's model of an issuing CA's key is held to, Kryoptic 1.5.5 and
 * SoftHSMv2 at main's ad79831a (pkcs11Kryoptic.test.ts, pkcs11SoftHsm.test.ts): checklist row 4.4h.111. pkcs11-tool
 * 0.27.1 is the first release with PKCS#11 3.2's ML-DSA, ML-KEM and SLH-DSA keys (its NEWS, OpenSC/OpenSC#3510). It is
 * a third consumer of the tokens beside the lab's own driver (tools/enterprise-pki/pkcs11_token.py) and OpenSSL through
 * pkcs11-provider; it backs no key up, clones no partition and carries nothing over a QKD link.
 *
 * For each token, a fresh one made by pkcs11-tool (--init-token, --init-pin): it reads the module as Cryptoki 3.2 and
 * lists its mechanisms, ML-DSA (CKM_ML_DSA) by name and the two key pair generation mechanisms by number, which 0.27.1
 * has no name for; it writes into the token the ML-DSA-44, -65 and -87 keys the page makes from its own seeds (RFC 9881's
 * seed form, and the public key's SubjectPublicKeyInfo), signs with each (CKM_ML_DSA, no context: 0.27.1 has no way to
 * give one), and the page verifies each signature with its own public key from the same seed; it verifies the page's
 * signature with the public key it wrote, and refuses one with a bit changed. It asks each token to make ML-DSA and
 * ML-KEM key pairs: Kryoptic does, and the page verifies what each ML-DSA key signs with the public key pkcs11-tool
 * reads out, and holds each ML-KEM public key to FIPS 203 section 7.2's checks; SoftHSMv2 refuses each request with
 * CKR_ATTRIBUTE_READ_ONLY, since pkcs11-tool 0.27.1 puts CKA_PARAMETER_SET in the private key's template, which PKCS#11
 * 3.2 says must not be specified when the key is generated (Tables 281 and 288, footnote 4 of
 * Table 13; sections 6.67.3 and 6.68.3), pinned, as the fix (OpenSC/OpenSC#3640) is in no release. pkcs11-tool 0.27.1
 * has no encapsulation or decapsulation (OpenSC/OpenSC#3894, also unreleased), pinned by its usage text.
 *
 * Runs only with OPENSC_PKCS11_TOOL, LAB_KRYOPTIC_MODULE and LAB_SOFTHSM_MODULE set (the CI job opensc), the library
 * path holding the OpenSSL each was built against.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { bitString, decode, expect as expectNode, integer, octetString, oid, readBitStringBytes, readOid, seq, TAG, tlv } from "./der";
import { checkEncapsulationKey, readMlKemSpki } from "./mlkemKeys";
import { ML_DSA, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";

const env = process.env;
const TOOL = env.OPENSC_PKCS11_TOOL ?? "";
/** Test values for a token made for the run and removed with the runner. */
const SO_PIN = "12345678";
const USER_PIN = "123456";
const LABEL = "lab";
const SETS: MlDsaSet[] = Object.values(ML_DSA);
const KEM_SETS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as const;

interface TokenCase {
  name: string;
  module: string;
  /** What pkcs11-tool -M prints for CKM_ML_KEM_KEY_PAIR_GEN and CKM_ML_KEM's key sizes. */
  kemKeySize: string;
  /** Whether the token makes the key pairs pkcs11-tool 0.27.1 asks for. */
  generates: boolean;
}
const TOKENS: TokenCase[] = [
  { name: "Kryoptic 1.5.5", module: env.LAB_KRYOPTIC_MODULE ?? "", kemKeySize: "{800,1568}", generates: true },
  // Its ML-KEM mechanisms give the decapsulation keys' sizes; PKCS#11 3.2 sections 6.68.4 and 6.68.5 say the range is
  // of ML-KEM public keys in bytes, as Kryoptic gives it: pinned in the row, and reported as softhsm/SoftHSMv2#963.
  { name: "SoftHSMv2 at ad79831a", module: env.LAB_SOFTHSM_MODULE ?? "", kemKeySize: "{1632,3168}", generates: false },
];

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`opensc/${label}/${n++}`), { dkLen: len });
}
const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i % o.length] ^= 1 << (i % 8);
  return o;
};
/** RFC 9881 section 6's seed form: OneAsymmetricKey version 0, the set's OID alone, privateKey [0] the 32-byte seed. */
const seedForm = (s: MlDsaSet, seed: Uint8Array) => seq(integer(0), seq(oid(s.oid)), octetString(tlv(0x80, seed)));
const spki = (s: MlDsaSet, pk: Uint8Array) => seq(seq(oid(s.oid)), bitString(pk));
function readSpki(der: Uint8Array): { oid: string; key: Uint8Array } {
  const [algId, key] = expectNode(decode(der), TAG.SEQUENCE, "SubjectPublicKeyInfo").children;
  return { oid: readOid(algId.children[0]), key: readBitStringBytes(key) };
}

describe.skipIf(!TOOL || TOKENS.some((t) => !t.module))("OpenSC 0.27.1's pkcs11-tool with the PKCS#11 3.2 tokens /ca's model is held to", () => {
  it("has no operation that encapsulates or decapsulates (OpenSC/OpenSC#3894 is in no release)", () => {
    const usage = spawnSync(TOOL, ["--help"], { encoding: "utf8" });
    const text = `${usage.stdout}${usage.stderr}`;
    expect(text).toMatch(/--keypairgen/);
    expect(text).toMatch(/--usage-encapsulate/);
    expect(text.replace(/--usage-encapsulate/g, "")).not.toMatch(/--(en|de)capsulate/);
  });

  for (const t of TOKENS) {
    describe(t.name, () => {
      // A fresh directory for the token, made when the tests run: Kryoptic reads KRYOPTIC_CONF, SoftHSMv2 SOFTHSM2_CONF.
      let dir = "";
      let tokenEnv: NodeJS.ProcessEnv = {};
      const tool = (args: string[]) => {
        const r = spawnSync(TOOL, ["--module", t.module, ...args], { env: tokenEnv, encoding: "utf8", timeout: 60_000 });
        return { status: r.status, out: `${r.stdout}${r.stderr}` };
      };
      const user = ["--token-label", LABEL, "--login", "--pin", USER_PIN];
      const file = (name: string, data?: Uint8Array) => {
        const path = join(dir, name);
        if (data) writeFileSync(path, data);
        return path;
      };

      beforeAll(() => {
        dir = mkdtempSync(join(tmpdir(), "opensc-"));
        tokenEnv = { ...env, KRYOPTIC_CONF: join(dir, "kryoptic.conf"), SOFTHSM2_CONF: join(dir, "softhsm2.conf") };
        writeFileSync(tokenEnv.KRYOPTIC_CONF!, `[[slots]]\nslot = 1\ndbtype = "sqlite"\ndbargs = "${join(dir, "token.sql")}"\n`);
        const tokens = join(dir, "softhsm-tokens");
        mkdirSync(tokens);
        writeFileSync(tokenEnv.SOFTHSM2_CONF!, `directories.tokendir = ${tokens}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n`);
        const made = tool(["--init-token", "--slot-index", "0", "--label", LABEL, "--so-pin", SO_PIN]);
        expect(made.out, made.out).toMatch(/Token successfully initialized/);
        const pin = tool(["--token-label", LABEL, "--init-pin", "--login", "--so-pin", SO_PIN, "--new-pin", USER_PIN]);
        expect(pin.out, pin.out).toMatch(/User PIN successfully initialized/);
      });

      it("reads it as Cryptoki 3.2 and lists ML-DSA by name and the ML-DSA and ML-KEM key pair generation mechanisms by number", () => {
        expect(tool(["-I"]).out).toMatch(/^Cryptoki version 3\.2$/m);
        const listed = tool(["--token-label", LABEL, "-M"]).out.split("\n").map((l) => l.trim());
        expect(listed).toContain("ML-DSA, keySize={1312,2592}, sign, verify");
        // CKM_ML_DSA_KEY_PAIR_GEN (0x1C) and CKM_ML_KEM_KEY_PAIR_GEN (0x0F): pkcs11-tool 0.27.1 has no name for them.
        expect(listed).toContain("mechtype-0x1C, keySize={1312,2592}, generate_key_pair");
        expect(listed).toContain(`mechtype-0xF, keySize=${t.kemKeySize}, generate_key_pair`);
        // CKM_ML_KEM, its CKF_ENCAPSULATE and CKF_DECAPSULATE flags (0x10000000, 0x20000000) printed as a number.
        expect(listed).toContain(`ML-KEM, keySize=${t.kemKeySize}, other flags=0x30000000`);
      });

      it("writes the ML-DSA keys the page makes from its seeds, signs with each what the page verifies with its own public key, and verifies the page's signatures", () => {
        const random = seeded(`write ${t.name}`);
        SETS.forEach((s, i) => {
          const seed = random(32);
          const mine = s.impl.keygen(seed);
          const id = `1${i + 1}`;
          const message = file(`message-${s.name}`, random(100 + i));
          const priv = tool([...user, "--write-object", file(`key-${s.name}.der`, seedForm(s, seed)), "--type", "privkey", "--id", id, "--usage-sign"]);
          expect(priv.status, priv.out).toBe(0);
          const pub = tool([...user, "--write-object", file(`pub-${s.name}.der`, spki(s, mine.publicKey)), "--type", "pubkey", "--id", id, "--usage-sign"]);
          expect(pub.status, pub.out).toBe(0);
          const signed = tool([...user, "--sign", "--mechanism", "ML-DSA", "--id", id, "--input-file", message, "--output-file", file(`sig-${s.name}`)]);
          expect(signed.status, signed.out).toBe(0);
          const theirs = Uint8Array.from(readFileSync(file(`sig-${s.name}`)));
          const text = Uint8Array.from(readFileSync(message));
          expect(theirs.length, s.name).toBe(s.sigBytes);
          expect(verifyMlDsa(s, mine.publicKey, text, theirs), `${t.name} ${s.name}: the page verifies the token's signature`).toBe(true);
          expect(verifyMlDsa(s, mine.publicKey, flip(text, i), theirs)).toBe(false);
          const ours = s.impl.sign(text, mine.secretKey, { extraEntropy: random(32) });
          const good = tool([...user, "--verify", "--mechanism", "ML-DSA", "--id", id, "--input-file", message, "--signature-file", file(`ours-${s.name}`, ours)]);
          expect(good.out, `${t.name} ${s.name}`).toMatch(/Signature is valid/);
          const bad = tool([...user, "--verify", "--mechanism", "ML-DSA", "--id", id, "--input-file", message, "--signature-file", file(`bent-${s.name}`, flip(ours, 77 + i))]);
          expect(bad.out, `${t.name} ${s.name}`).toMatch(/Invalid signature/);
        });
      });

      it(t.generates ? "makes ML-DSA and ML-KEM key pairs: the page verifies what each ML-DSA key signs and holds each ML-KEM public key to FIPS 203's checks"
        : "is refused each ML-DSA and ML-KEM key pair, for CKA_PARAMETER_SET in the private key's template (CKR_ATTRIBUTE_READ_ONLY)", () => {
        const random = seeded(`generate ${t.name}`);
        const types = [...SETS.map((s) => s.name), ...KEM_SETS];
        types.forEach((type, i) => {
          const id = `2${i + 1}`;
          const made = tool([...user, "--keypairgen", "--key-type", type, "--id", id, "--label", type]);
          if (!t.generates) {
            expect(made.status, `${t.name} ${type}`).not.toBe(0);
            expect(made.out, `${t.name} ${type}`).toMatch(/C_GenerateKeyPair failed: rv = CKR_ATTRIBUTE_READ_ONLY \(0x10\)/);
            return;
          }
          expect(made.status, made.out).toBe(0);
          const out = file(`made-${type}.der`);
          const read = tool(["--token-label", LABEL, "--read-object", "--type", "pubkey", "--id", id, "--output-file", out]);
          expect(read.status, read.out).toBe(0);
          const der = Uint8Array.from(readFileSync(out));
          const s = SETS.find((x) => x.name === type);
          if (s) {
            const { oid: algorithm, key } = readSpki(der);
            expect([algorithm, key.length], type).toEqual([s.oid, s.pkBytes]);
            const message = file(`made-message-${type}`, random(64));
            const sig = file(`made-sig-${type}`);
            const signed = tool([...user, "--sign", "--mechanism", "ML-DSA", "--id", id, "--input-file", message, "--output-file", sig]);
            expect(signed.status, signed.out).toBe(0);
            expect(verifyMlDsa(s, key, Uint8Array.from(readFileSync(message)), Uint8Array.from(readFileSync(sig))), type).toBe(true);
          } else {
            const { set, publicKey } = readMlKemSpki(der);
            expect(set.name).toBe(type);
            expect(checkEncapsulationKey(set, publicKey).map((c) => c.ok), type).toEqual([true, true]);
          }
        });
      });
    });
  }
});
