/**
 * mlkem-native v2.1.0 (pq-code-package/mlkem-native, Apache-2.0 OR ISC OR MIT), a C implementation of ML-KEM built
 * from submodules/mlkem-native by tools/mlkem-native/build.sh, held against the pages' ML-KEM: @noble/post-quantum
 * through src/lib/pki/mlkemKeys.ts, as /tls, /ca and /pgp use it, and the pages' own input checks of FIPS 203 section 7.
 * A third implementation beside Project Wycheproof's files (rows 4.4g.10 and 4.4h.29) and the browser's own ML-KEM
 * (row 4.4g.12): checklist row 4.4g.13.
 *
 * For each of ML-KEM-512, -768 and -1024, and 20 seeds each: the same encapsulation and decapsulation keys from the same
 * d and z; the same ciphertext and shared secret from the same m; each side decapsulating the other's ciphertext to that
 * secret; and a changed ciphertext giving both sides J(z || c), the implicit-rejection value of FIPS 203 Algorithm 18,
 * computed here a third time, rather than the secret. Then the input checks: an encapsulation key with a coefficient of
 * q or more, which the pages' modulus check, @noble/post-quantum and mlkem-native all refuse (mlkem-native with
 * MLK_ERR_INVALID_PK), and an expanded key whose H(ek) is not its ek's, which the pages' hash check, @noble/post-quantum
 * and mlkem-native all refuse (MLK_ERR_INVALID_SK).
 *
 * Runs only with MLKEM_NATIVE_BIN set to the harness tools/mlkem-native/build.sh makes (the CI job enterprise-pki).
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { hex } from "./der";
import { checkEncapsulationKey, checkMlKemPrivateKey, KEM_KEY_CHECK, ML_KEM_BY_NAME, splitExpanded, type MlKemSetName } from "./mlkemKeys";

const BIN = process.env.MLKEM_NATIVE_BIN ?? "";
const SETS: readonly [MlKemSetName, number][] = [["ML-KEM-512", 512], ["ML-KEM-768", 768], ["ML-KEM-1024", 1024]];
const SEEDS = 20;
/** mlkem-native's return codes (mlkem/mlkem_native.h). */
const MLK_ERR_INVALID_PK = -4;
const MLK_ERR_INVALID_SK = -5;

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`mlkem-native/${label}/${n++}`), { dkLen: len });
}
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

/** The harness's line protocol (tools/mlkem-native/harness.c): one request a line, one answer a line. */
class Harness {
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly waiting: ((line: string) => void)[] = [];

  constructor(bin: string) {
    this.proc = spawn(bin, [], { stdio: "pipe" });
    createInterface({ input: this.proc.stdout }).on("line", (line) => this.waiting.shift()?.(line));
  }

  private ask(request: string): Promise<string[]> {
    return new Promise((resolve) => {
      this.waiting.push((line) => resolve(line.split(" ")));
      this.proc.stdin.write(`${request}\n`);
    });
  }

  async keygen(set: number, coins: Uint8Array) {
    const [status, ek, dk] = await this.ask(`kg ${set} ${hex(coins)}`);
    expect(status, `keygen ${set}`).toBe("ok");
    return { ek: bytes(ek), dk: bytes(dk) };
  }

  async encapsulate(set: number, ek: Uint8Array, m: Uint8Array): Promise<{ ct: Uint8Array; ss: Uint8Array } | { error: number }> {
    const [status, a, b] = await this.ask(`enc ${set} ${hex(ek)} ${hex(m)}`);
    return status === "ok" ? { ct: bytes(a), ss: bytes(b) } : { error: Number(a) };
  }

  async decapsulate(set: number, dk: Uint8Array, ct: Uint8Array): Promise<{ ss: Uint8Array } | { error: number }> {
    const [status, a] = await this.ask(`dec ${set} ${hex(dk)} ${hex(ct)}`);
    return status === "ok" ? { ss: bytes(a) } : { error: Number(a) };
  }

  async checkPublicKey(set: number, ek: Uint8Array): Promise<number> {
    const [status, code] = await this.ask(`cpk ${set} ${hex(ek)}`);
    return status === "ok" ? 0 : Number(code);
  }

  close() {
    this.proc.stdin.end();
  }
}

const secretOf = (r: { ss: Uint8Array } | { error: number }) => ("ss" in r ? hex(r.ss) : `error ${r.error}`);

describe.skipIf(!BIN)("mlkem-native v2.1.0 against the pages' ML-KEM", () => {
  let native: Harness;
  beforeAll(() => {
    native = new Harness(BIN);
  });
  afterAll(() => native.close());

  it.each(SETS)("%s: the same keys, ciphertexts and shared secrets, each side decapsulating the other's", async (name, set) => {
    const page = ML_KEM_BY_NAME[name].impl;
    const random = seeded(`agree ${name}`);
    for (let i = 0; i < SEEDS; i++) {
      const coins = random(64);
      const m = random(32);
      const mine = page.keygen(coins);
      const theirs = await native.keygen(set, coins);
      expect(hex(theirs.ek), `${name} seed ${i}: ek`).toBe(hex(mine.publicKey));
      expect(hex(theirs.dk), `${name} seed ${i}: dk`).toBe(hex(mine.secretKey));
      const sent = page.encapsulate(mine.publicKey, m);
      const got = await native.encapsulate(set, theirs.ek, m);
      expect("ct" in got && hex(got.ct), `${name} seed ${i}: ciphertext`).toBe(hex(sent.cipherText));
      expect("ss" in got && hex(got.ss), `${name} seed ${i}: shared secret`).toBe(hex(sent.sharedSecret));
      // Each side decapsulates the other's ciphertext.
      expect(secretOf(await native.decapsulate(set, theirs.dk, sent.cipherText))).toBe(hex(sent.sharedSecret));
      if ("ct" in got) expect(hex(page.decapsulate(got.ct, mine.secretKey))).toBe(hex(got.ss));
    }
  });

  it.each(SETS)("%s: a changed ciphertext gives both sides J(z || c), not the shared secret", async (name, set) => {
    const page = ML_KEM_BY_NAME[name].impl;
    const random = seeded(`reject ${name}`);
    for (let i = 0; i < SEEDS; i++) {
      const coins = random(64);
      const keys = page.keygen(coins);
      const { cipherText, sharedSecret } = page.encapsulate(keys.publicKey, random(32));
      const changed = Uint8Array.from(cipherText);
      changed[i * 37 % changed.length] ^= 1 << (i % 8);
      // FIPS 203 Algorithm 18, line 7: K-bar = J(z || c), J being SHAKE256 to 32 bytes, z the last 32 bytes of the seed.
      const rejection = hex(shake256(new Uint8Array([...coins.subarray(32), ...changed]), { dkLen: 32 }));
      const theirs = secretOf(await native.decapsulate(set, keys.secretKey, changed));
      expect(theirs, `${name} change ${i}`).toBe(rejection);
      expect(hex(page.decapsulate(changed, keys.secretKey)), `${name} change ${i}`).toBe(rejection);
      expect(rejection).not.toBe(hex(sharedSecret));
    }
  });

  it.each(SETS)("%s: all three refuse an ek with a coefficient of q or more, and an expanded key whose H(ek) is not its ek's", async (name, set) => {
    const s = ML_KEM_BY_NAME[name];
    const random = seeded(`refuse ${name}`);
    const keys = s.impl.keygen(random(64));
    // FIPS 203 section 7.2: the first coefficient of ek set to 4095, which is not below q = 3329.
    const badEk = Uint8Array.from(keys.publicKey);
    badEk[0] = 0xff;
    badEk[1] |= 0x0f;
    expect(checkEncapsulationKey(s, badEk).find((c) => c.name === KEM_KEY_CHECK.modulus)?.ok).toBe(false);
    expect(() => s.impl.encapsulate(badEk, random(32))).toThrow();
    expect(await native.checkPublicKey(set, badEk)).toBe(MLK_ERR_INVALID_PK);
    expect(await native.encapsulate(set, badEk, random(32))).toEqual({ error: MLK_ERR_INVALID_PK });
    expect(await native.checkPublicKey(set, keys.publicKey)).toBe(0);
    // FIPS 203 section 7.3: one bit of the expanded key's H(ek) changed.
    const badDk = Uint8Array.from(keys.secretKey);
    splitExpanded(s, badDk).h[0] ^= 1; // a view into badDk
    const { cipherText } = s.impl.encapsulate(keys.publicKey, random(32));
    const checked = checkMlKemPrivateKey({ set: s, form: "expanded", expanded: badDk }).checks;
    expect(checked.find((c) => c.name === KEM_KEY_CHECK.hash)?.ok).toBe(false);
    expect(() => s.impl.decapsulate(cipherText, badDk)).toThrow();
    expect(await native.decapsulate(set, badDk, cipherText)).toEqual({ error: MLK_ERR_INVALID_SK });
  });
});
