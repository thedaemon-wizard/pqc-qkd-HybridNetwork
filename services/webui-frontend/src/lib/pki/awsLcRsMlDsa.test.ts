/**
 * aws-lc-rs 1.20.0 (aws/aws-lc-rs, ISC AND (Apache-2.0 OR ISC)), the Rust API over AWS-LC (aws-lc-sys 0.48.0, AWS-LC
 * 5.16.0), held against the pages' ML-DSA: @noble/post-quantum through src/lib/pki/mldsaKeys.ts, whose verifyMlDsa every
 * lab's check calls, and its readPrivateKeyInfo and checkPrivateKey for RFC 9881's private key forms. Checklist row
 * 4.4f.33. 1.20.0 added the two things this is about: signature contexts, PqdsaKeyPair::sign_with_context and
 * PqdsaVerifier::verify_with_context behind its "unstable" feature (aws/aws-lc-rs#1340), and PqdsaKeyPair::seed, which
 * gives a key's seed back (aws/aws-lc-rs#1343). tools/aws-lc-rs answers one line per request.
 *
 * For each of ML-DSA-44, -65 and -87: from 20 seeds, from_seed gives the page's public and expanded private keys, seed()
 * gives the seed back and to_pkcs8v1 writes RFC 9881's seed form of it; the seeds generate() keys give back remake, in
 * the page, the public keys aws-lc-rs made; each side verifies the other's signatures with a context of 1 to 255 bytes,
 * and both refuse a changed bit, another context and the empty one; both refuse a context of 256 bytes (FIPS 204
 * Algorithms 2 and 3, line 1). RFC 9881 Appendix C: aws-lc-rs reads C.1's nine keys, each set in its three forms, to
 * C.2's public keys, writes the seed form back byte for byte from C.1's seeds, takes the expanded key from_raw_private_key
 * and verifies C.3's three certificates' signatures; it refuses C.4's three inconsistent keys, each of which the page's
 * checks refuse for its own reason (the seed and the expanded key disagree, tr is not H(pk), t0 is not the low bits of
 * A*s1 + s2), all three as InvalidEncoding.
 *
 * Runs only with AWS_LC_RS_MLDSA set to the binary tools/aws-lc-rs builds (the CI job aws-lc-rs).
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { decode, expect as expectNode, fromBase64, hex, readBitStringBytes, readOid, TAG } from "./der";
import { checkPrivateKey, ML_DSA, MAX_CONTEXT_BYTES, readPrivateKeyInfo, verifyMlDsa, type MlDsaSet } from "./mldsaKeys";
import { CERTIFICATES, INCONSISTENT, PRIVATE_KEYS, PUBLIC_KEYS, type MlDsaSetName } from "./vectors/rfc9881AppendixC";
import { readCertificate } from "./x509";

const BIN = process.env.AWS_LC_RS_MLDSA ?? "";
const SETS: readonly [MlDsaSetName, number][] = [["ML-DSA-44", 44], ["ML-DSA-65", 65], ["ML-DSA-87", 87]];
const SEEDS = 20;
const setNamed = (name: MlDsaSetName): MlDsaSet => Object.values(ML_DSA).find((s) => s.name === name)!;

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`aws-lc-rs/${label}/${n++}`), { dkLen: len });
}
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
/** The harness writes "-" for an empty context or message. */
const arg = (b: Uint8Array) => (b.length ? hex(b) : "-");
const flip = (b: Uint8Array, i: number) => {
  const o = Uint8Array.from(b);
  o[i % o.length] ^= 1 << (i % 8);
  return o;
};
function spkiKey(der: Uint8Array): Uint8Array {
  const [, key] = expectNode(decode(der), TAG.SEQUENCE, "SubjectPublicKeyInfo").children;
  return readBitStringBytes(key);
}

/** The harness's line protocol (tools/aws-lc-rs/src/main.rs): one request a line, one answer a line. */
class Harness {
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly waiting: ((line: string) => void)[] = [];

  constructor(bin: string) {
    this.proc = spawn(bin, [], { stdio: "pipe" });
    createInterface({ input: this.proc.stdout }).on("line", (line) => this.waiting.shift()?.(line));
  }

  async ask(request: string): Promise<string[]> {
    const words = await new Promise<string[]>((resolve) => {
      this.waiting.push((line) => resolve(line.split(" ")));
      this.proc.stdin.write(`${request}\n`);
    });
    expect(words[0], `${request.split(" ")[0]}: ${words.join(" ")}`).not.toBe("fail");
    return words;
  }

  async ok(request: string): Promise<string[]> {
    const words = await this.ask(request);
    expect(words[0], `${request.split(" ")[0]}: ${words.join(" ")}`).toBe("ok");
    return words.slice(1);
  }

  close() {
    this.proc.stdin.end();
  }
}

describe.skipIf(!BIN)("aws-lc-rs 1.20.0's ML-DSA against the pages'", () => {
  let aws: Harness;
  beforeAll(() => {
    aws = new Harness(BIN);
  });
  afterAll(() => aws.close());

  it.each(SETS)("%s: from_seed gives the page's keys from the page's seeds, seed() gives the seed back, and to_pkcs8v1 writes RFC 9881's seed form", async (name, set) => {
    const s = setNamed(name);
    const random = seeded(`seed ${name}`);
    for (let i = 0; i < SEEDS; i++) {
      const seed = random(32);
      const mine = s.impl.keygen(seed);
      const [pk, sk, back, p8] = await aws.ok(`kg ${set} ${hex(seed)}`);
      expect(pk, `${name} seed ${i}: pk`).toBe(hex(mine.publicKey));
      expect(sk, `${name} seed ${i}: sk`).toBe(hex(mine.secretKey));
      expect(back, `${name} seed ${i}: seed()`).toBe(hex(seed));
      const key = readPrivateKeyInfo(bytes(p8));
      expect([key.set.name, key.form, hex(key.seed!)], `${name} seed ${i}: PKCS #8`).toEqual([name, "seed", hex(seed)]);
      expect(checkPrivateKey(key, mine.publicKey).checks.every((c) => c.ok)).toBe(true);
    }
  });

  it.each(SETS)("%s: the seed a generated key gives back (seed(), new in 1.20.0) remakes it in the page", async (name, set) => {
    const s = setNamed(name);
    for (let i = 0; i < 5; i++) {
      const [seed, pk] = await aws.ok(`gen ${set}`);
      expect(hex(s.impl.keygen(bytes(seed)).publicKey), `${name} key ${i}`).toBe(pk);
    }
  });

  it.each(SETS)("%s: each verifies the other's signatures with a context (new in 1.20.0), and both refuse a changed bit, another context and the empty one", async (name, set) => {
    const s = setNamed(name);
    const random = seeded(`context ${name}`);
    for (let i = 0; i < SEEDS; i++) {
      const seed = random(32);
      const mine = s.impl.keygen(seed);
      const message = random(i * 13);
      // 1 to 255 bytes, the bounds included: FIPS 204 Algorithm 2, line 1.
      const context = random(i === 0 ? 1 : i === 1 ? MAX_CONTEXT_BYTES : 1 + ((i * 37) % MAX_CONTEXT_BYTES));
      const other = flip(context, i);
      const [theirs] = await aws.ok(`sign ${set} ${hex(seed)} ${arg(context)} ${arg(message)}`);
      expect(verifyMlDsa(s, mine.publicKey, message, bytes(theirs), context), `${name} ${i}: the page verifies aws-lc-rs's`).toBe(true);
      expect(verifyMlDsa(s, mine.publicKey, message, bytes(theirs), other)).toBe(false);
      expect(verifyMlDsa(s, mine.publicKey, message, bytes(theirs), new Uint8Array())).toBe(false);
      const ours = s.impl.sign(message, mine.secretKey, { context, extraEntropy: random(32) });
      const vfy = (sig: Uint8Array, ctx: Uint8Array) => aws.ask(`vfy ${set} ${hex(mine.publicKey)} ${hex(sig)} ${arg(ctx)} ${arg(message)}`);
      expect((await vfy(ours, context))[0], `${name} ${i}: aws-lc-rs verifies the page's`).toBe("ok");
      expect((await vfy(flip(ours, i * 31), context))[0]).toBe("error");
      expect((await vfy(ours, other))[0]).toBe("error");
      expect((await vfy(ours, new Uint8Array()))[0]).toBe("error");
    }
  });

  it("both refuse a context of 256 bytes (FIPS 204 Algorithms 2 and 3, line 1)", async () => {
    const s = setNamed("ML-DSA-65");
    const random = seeded("long context");
    const seed = random(32);
    const mine = s.impl.keygen(seed);
    const long = random(MAX_CONTEXT_BYTES + 1);
    const message = random(40);
    expect((await aws.ask(`sign 65 ${hex(seed)} ${hex(long)} ${hex(message)}`))[0]).toBe("error");
    expect(() => s.impl.sign(message, mine.secretKey, { context: long })).toThrow();
    const sig = s.impl.sign(message, mine.secretKey, { context: long.subarray(0, MAX_CONTEXT_BYTES) });
    expect((await aws.ask(`vfy 65 ${hex(mine.publicKey)} ${hex(sig)} ${hex(long)} ${hex(message)}`))[0]).toBe("error");
    expect(verifyMlDsa(s, mine.publicKey, message, sig, long)).toBe(false);
  });

  it("RFC 9881 Appendix C: it reads C.1's keys in their three forms, writes the seed form back, verifies C.3's certificates, and refuses C.4's three inconsistent keys", async () => {
    for (const [name, set] of SETS) {
      const s = setNamed(name);
      const pub = spkiKey(fromBase64(PUBLIC_KEYS[name]));
      for (const form of ["seed", "expanded", "both"] as const) {
        const [pk] = await aws.ok(`p8 ${set} ${hex(fromBase64(PRIVATE_KEYS[name][form]))}`);
        expect(pk, `${name} ${form}`).toBe(hex(pub));
      }
      const seedForm = fromBase64(PRIVATE_KEYS[name].seed);
      const [, , , p8] = await aws.ok(`kg ${set} ${hex(readPrivateKeyInfo(seedForm).seed!)}`);
      expect(p8, `${name}: to_pkcs8v1 is C.1's seed form`).toBe(hex(seedForm));
      const [, sk] = await aws.ok(`kg ${set} ${hex(readPrivateKeyInfo(seedForm).seed!)}`);
      expect((await aws.ok(`raw ${set} ${sk}`))[0], `${name}: from_raw_private_key`).toBe(hex(pub));
      const cert = readCertificate(fromBase64(CERTIFICATES[name]));
      expect(cert.spkiOid).toBe(s.oid);
      expect((await aws.ask(`vfy ${set} ${hex(cert.publicKey)} ${hex(cert.signature)} - ${hex(cert.tbs)}`))[0], `${name} C.3`).toBe("ok");
      expect((await aws.ask(`vfy ${set} ${hex(cert.publicKey)} ${hex(flip(cert.signature, 7))} - ${hex(cert.tbs)}`))[0]).toBe("error");
    }
    // C.4: ML-DSA-44 keys wrong on purpose. The page refuses each for the reason C.4 gives it, and aws-lc-rs refuses each.
    const reasons = ["seed regenerates the expanded key", "tr is H(pk)", "t0 is the low bits of A*s1 + s2"];
    const verdicts: string[] = [];
    for (const [i, b64] of INCONSISTENT.entries()) {
      const der = fromBase64(b64);
      const key = readPrivateKeyInfo(der);
      expect(readOid(decode(der).children[1].children[0])).toBe(setNamed("ML-DSA-44").oid);
      expect(checkPrivateKey(key).checks.filter((c) => !c.ok).map((c) => c.name), `C.4 key ${i + 1}: the page`).toEqual([reasons[i]]);
      verdicts.push((await aws.ask(`p8 44 ${hex(der)}`)).join(" "));
    }
    expect(verdicts, "aws-lc-rs on C.4's keys 1, 2 and 3").toEqual(Array(3).fill('error KeyRejected("InvalidEncoding")'));
  });
});
