/**
 * mldsa-native v2.1.0 (pq-code-package/mldsa-native, Apache-2.0 OR ISC OR MIT), a C implementation of ML-DSA built
 * from submodules/mldsa-native by tools/mldsa-native/build.sh, held against the pages' ML-DSA: @noble/post-quantum
 * through src/lib/pki/mldsaKeys.ts, whose verifyMlDsa every lab's check calls, and the pages' own FIPS 204 arithmetic
 * that rebuilds a public key from an expanded secret key. A further implementation beside Project Wycheproof's files
 * (rows 4.4f.13 and 4.4f.14) and the browser's own ML-DSA (row 4.4f.16): checklist row 4.4f.17.
 *
 * For each of ML-DSA-44, -65 and -87, and 20 seeds each: the same public and secret key from the same seed; the same
 * signature from the same message, context and rnd (FIPS 204 Algorithm 7 with the prefix of Algorithm 2); each side
 * verifying the other's signature, and refusing it when one bit of it or the context changes; the same signature over a
 * caller's 64-byte mu (the "external mu" of FIPS 204 Algorithm 7, line 6), each verifying the other's. Then the public
 * key from the expanded secret key, which mldsa-native's pk_from_sk, @noble/post-quantum and the pages' own skDecode
 * and recomputeT give alike, and an expanded key whose tr is not H(pk), which mldsa-native refuses
 * (MLD_ERR_INVALID_KEY) and the pages' check names.
 *
 * Runs only with MLDSA_NATIVE_BIN set to the harness tools/mldsa-native/build.sh makes (the CI job enterprise-pki).
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { hex } from "./der";
import { checkPrivateKey, ML_DSA, recomputeT, skDecode, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";

const BIN = process.env.MLDSA_NATIVE_BIN ?? "";
const SETS: readonly [MlDsaSet["name"], number][] = [["ML-DSA-44", 44], ["ML-DSA-65", 65], ["ML-DSA-87", 87]];
const SEEDS = 20;
/** mldsa-native's return codes (mldsa/mldsa_native.h). */
const MLD_ERR_INVALID_SIGNATURE = -6;
const MLD_ERR_INVALID_KEY = -7;

const setNamed = (name: MlDsaSet["name"]) => Object.values(ML_DSA).find((s) => s.name === name)!;

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`mldsa-native/${label}/${n++}`), { dkLen: len });
}
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
/** The harness writes "-" for an empty context or message. */
const arg = (b: Uint8Array) => (b.length ? hex(b) : "-");
const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i % o.length] ^= 1 << (i % 8);
  return o;
};

/** The harness's line protocol (tools/mldsa-native/harness.c): one request a line, one answer a line. */
class Harness {
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly waiting: ((line: string) => void)[] = [];

  constructor(bin: string) {
    this.proc = spawn(bin, [], { stdio: "pipe" });
    createInterface({ input: this.proc.stdout }).on("line", (line) => this.waiting.shift()?.(line));
  }

  ask(request: string): Promise<string[]> {
    return new Promise((resolve) => {
      this.waiting.push((line) => resolve(line.split(" ")));
      this.proc.stdin.write(`${request}\n`);
    });
  }

  close() {
    this.proc.stdin.end();
  }
}

/** 0 for "ok", else mldsa-native's code. */
const code = ([status, value]: string[]) => (status === "ok" ? 0 : Number(value));

describe.skipIf(!BIN)("mldsa-native v2.1.0 against the pages' ML-DSA", () => {
  let native: Harness;
  beforeAll(() => {
    native = new Harness(BIN);
  });
  afterAll(() => native.close());

  it.each(SETS)("%s: the same keys and signatures from the same seed, message, context and rnd, each verifying the other's", async (name, set) => {
    const s = setNamed(name);
    const random = seeded(`agree ${name}`);
    for (let i = 0; i < SEEDS; i++) {
      const seed = random(32);
      const rnd = random(32);
      const message = random(i * 13);
      const context = random(i % 4 === 0 ? 0 : i * 12);
      const mine = s.impl.keygen(seed);
      const [status, pk, sk] = await native.ask(`kg ${set} ${hex(seed)}`);
      expect(status, `${name} seed ${i}`).toBe("ok");
      expect(pk, `${name} seed ${i}: pk`).toBe(hex(mine.publicKey));
      expect(sk, `${name} seed ${i}: sk`).toBe(hex(mine.secretKey));
      const signed = s.impl.sign(message, mine.secretKey, { context, extraEntropy: rnd });
      const [signStatus, theirs] = await native.ask(`sign ${set} ${sk} ${hex(rnd)} ${arg(context)} ${arg(message)}`);
      expect(signStatus).toBe("ok");
      expect(theirs, `${name} seed ${i}: signature`).toBe(hex(signed));
      // Each verifies the other's: the pages through verifyMlDsa, as every lab's check does.
      expect(code(await native.ask(`vfy ${set} ${pk} ${hex(signed)} ${arg(context)} ${arg(message)}`))).toBe(0);
      expect(verifyMlDsa(s, mine.publicKey, message, bytes(theirs), context)).toBe(true);
      // A changed bit of the signature, and another context, are refused by both.
      const bent = flip(signed, i * 31);
      expect(code(await native.ask(`vfy ${set} ${pk} ${hex(bent)} ${arg(context)} ${arg(message)}`))).toBe(MLD_ERR_INVALID_SIGNATURE);
      expect(verifyMlDsa(s, mine.publicKey, message, bent, context)).toBe(false);
      const other = Uint8Array.from([...context, 0x2a]);
      expect(code(await native.ask(`vfy ${set} ${pk} ${hex(signed)} ${arg(other)} ${arg(message)}`))).toBe(MLD_ERR_INVALID_SIGNATURE);
      expect(verifyMlDsa(s, mine.publicKey, message, bytes(theirs), other)).toBe(false);
    }
  });

  it.each(SETS)("%s: the same signature over an external mu, each verifying the other's", async (name, set) => {
    const s = setNamed(name);
    const random = seeded(`mu ${name}`);
    for (let i = 0; i < SEEDS; i++) {
      const keys = s.impl.keygen(random(32));
      const mu = random(64);
      const rnd = random(32);
      const signed = s.impl.internal.sign(mu, keys.secretKey, { externalMu: true, extraEntropy: rnd });
      const [status, theirs] = await native.ask(`signmu ${set} ${hex(keys.secretKey)} ${hex(rnd)} ${hex(mu)}`);
      expect(status).toBe("ok");
      expect(theirs, `${name} mu ${i}`).toBe(hex(signed));
      expect(code(await native.ask(`vfymu ${set} ${hex(keys.publicKey)} ${hex(signed)} ${hex(mu)}`))).toBe(0);
      expect(s.impl.internal.verify(bytes(theirs), mu, keys.publicKey, { externalMu: true })).toBe(true);
      expect(code(await native.ask(`vfymu ${set} ${hex(keys.publicKey)} ${hex(signed)} ${hex(flip(mu, i))}`))).toBe(MLD_ERR_INVALID_SIGNATURE);
    }
  });

  it.each(SETS)("%s: the same public key from the expanded secret key, and both refuse one whose tr is not H(pk)", async (name, set) => {
    const s = setNamed(name);
    const random = seeded(`pk ${name}`);
    for (let i = 0; i < 5; i++) {
      const keys = s.impl.keygen(random(32));
      const [status, pk] = await native.ask(`pkfromsk ${set} ${hex(keys.secretKey)}`);
      expect(status).toBe("ok");
      expect(pk).toBe(hex(keys.publicKey));
      expect(hex(recomputeT(s, skDecode(s, keys.secretKey)).publicKey)).toBe(pk);
      // FIPS 204 Algorithm 24: tr is the 64 bytes after rho and K.
      const badSk = flip(keys.secretKey, 64 + i);
      expect(code(await native.ask(`pkfromsk ${set} ${hex(badSk)}`))).toBe(MLD_ERR_INVALID_KEY);
      const checks = checkPrivateKey({ set: s, form: "expanded", expanded: badSk }).checks;
      expect(checks.find((c) => c.name === "tr is H(pk)")?.ok).toBe(false);
    }
  });
});
