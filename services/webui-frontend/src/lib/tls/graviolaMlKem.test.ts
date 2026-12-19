/**
 * graviola 0.4.6's ML-KEM-768 (ctz/graviola, Apache-2.0 OR ISC OR MIT-0), whose FIPS 203 construction is its own Rust
 * over s2n-bignum's arithmetic, held against /tls's ML-KEM-768: the ML-KEM part of X25519MLKEM768 and SecP256r1MLKEM768
 * (src/lib/tls/hybrid.ts, @noble/post-quantum's ml_kem768 behind the page's own checks of FIPS 203 section 7.2),
 * checklist row 4.4g.51. tools/graviola's graviola-mlkem answers one line per request; its deterministic entry points
 * are graviola's own, public but left out of its documentation for its tests (keygen_internal from d || z,
 * encaps_internal from m, decaps_internal), beside its documented generate, encaps and EncapKey::from_bytes.
 *
 * For 20 seeds: the same encapsulation and decapsulation keys from the same d and z, the same ciphertext and shared
 * secret from the same m, each side decapsulating the other's ciphertext; graviola's random keys and encapsulation, which
 * the page decapsulates and encapsulates to; X25519MLKEM768 through /tls's own clientShare, serverRespond and
 * clientFinish with graviola as the other side's ML-KEM; a changed ciphertext giving both sides J(z || c), FIPS 203
 * Algorithm 18's implicit-rejection value, computed here a third time; and an encapsulation key with a coefficient of q
 * or more, which the page's check, @noble/post-quantum and graviola's from_bytes (OutOfRange) refuse. graviola takes no
 * expanded decapsulation key from outside (it makes one from d || z), so FIPS 203 section 7.3's checks of one have no
 * counterpart here.
 *
 * Runs only with GRAVIOLA_MLKEM set to that binary (the CI job graviola).
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { hex } from "../pki/der";
import { clientFinish, clientShare, ecdhKeyPair, encapsulationKeyCheck, HYBRIDS, serverRespond, TlsAlert } from "./hybrid";

const BIN = process.env.GRAVIOLA_MLKEM ?? "";
const SEEDS = 20;
/** The ML-KEM-768 of /tls's two ML-KEM-768 hybrids: the same object in both. */
const KEM = HYBRIDS.X25519MLKEM768.kem;
const X25519MLKEM768 = HYBRIDS.X25519MLKEM768;

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`graviola/${label}/${n++}`), { dkLen: len });
}
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const j = (z: Uint8Array, c: Uint8Array) => hex(shake256(new Uint8Array([...z, ...c]), { dkLen: 32 }));

type Sealed = { ct: Uint8Array; ss: Uint8Array } | { error: string };

/** The harness's line protocol (tools/graviola/src/bin/graviola-mlkem.rs): one request a line, one answer a line. */
class Harness {
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly waiting: ((line: string) => void)[] = [];

  constructor(bin: string) {
    this.proc = spawn(bin, [], { stdio: "pipe" });
    createInterface({ input: this.proc.stdout }).on("line", (line) => this.waiting.shift()?.(line));
  }

  private async ask(request: string): Promise<string[]> {
    const words = await new Promise<string[]>((resolve) => {
      this.waiting.push((line) => resolve(line.split(" ")));
      this.proc.stdin.write(`${request}\n`);
    });
    expect(words[0], `${request.split(" ")[0]}: ${words.join(" ")}`).not.toBe("fail");
    return words;
  }

  async keygen(seed: Uint8Array) {
    const [status, ek, dk] = await this.ask(`kg ${hex(seed)}`);
    expect(status, "keygen").toBe("ok");
    return { ek: bytes(ek), dk: bytes(dk) };
  }

  async randomKey() {
    const [status, id, ek, dk] = await this.ask("kgr");
    expect(status, "generate").toBe("ok");
    return { id, ek: bytes(ek), dk: bytes(dk) };
  }

  async encapsulate(ek: Uint8Array, m?: Uint8Array): Promise<Sealed> {
    const [status, a, b] = await this.ask(m ? `enc ${hex(ek)} ${hex(m)}` : `encr ${hex(ek)}`);
    return status === "ok" ? { ct: bytes(a), ss: bytes(b) } : { error: a };
  }

  /** Decapsulation by the key graviola makes from the seed, or by one of its random keys. */
  async decapsulate(key: Uint8Array | string, ct: Uint8Array): Promise<string> {
    const [status, ss] = await this.ask(typeof key === "string" ? `decr ${key} ${hex(ct)}` : `dec ${hex(key)} ${hex(ct)}`);
    expect(status, "decapsulate").toBe("ok");
    return ss;
  }

  close() {
    this.proc.stdin.end();
  }
}

function sealed(r: Sealed): { ct: Uint8Array; ss: Uint8Array } {
  if ("error" in r) throw new Error(`graviola refused to encapsulate: ${r.error}`);
  return r;
}

describe.skipIf(!BIN)("graviola 0.4.6's ML-KEM-768 against /tls's", () => {
  let graviola: Harness;
  beforeAll(() => {
    graviola = new Harness(BIN);
  });
  afterAll(() => graviola.close());

  it("gives the same keys, ciphertexts and shared secrets from the same seeds, each side decapsulating the other's", async () => {
    const random = seeded("agree");
    for (let i = 0; i < SEEDS; i++) {
      const seed = random(64);
      const m = random(32);
      const mine = KEM.impl.keygen(seed);
      const theirs = await graviola.keygen(seed);
      expect(hex(theirs.ek), `seed ${i}: ek`).toBe(hex(mine.publicKey));
      expect(hex(theirs.dk), `seed ${i}: dk`).toBe(hex(mine.secretKey));
      const sent = KEM.impl.encapsulate(mine.publicKey, m);
      const got = sealed(await graviola.encapsulate(theirs.ek, m));
      expect(hex(got.ct), `seed ${i}: ciphertext`).toBe(hex(sent.cipherText));
      expect(hex(got.ss), `seed ${i}: shared secret`).toBe(hex(sent.sharedSecret));
      expect(await graviola.decapsulate(seed, sent.cipherText)).toBe(hex(sent.sharedSecret));
      expect(hex(KEM.impl.decapsulate(got.ct, mine.secretKey))).toBe(hex(got.ss));
    }
  });

  it("agrees through graviola's random keys and its own encapsulation", async () => {
    const random = seeded("random");
    for (let i = 0; i < SEEDS; i++) {
      const theirs = await graviola.randomKey();
      encapsulationKeyCheck(theirs.ek, KEM); // the page's FIPS 203 section 7.2 check passes graviola's key
      // graviola encapsulates to its own key with its randomness; the page decapsulates with graviola's dk.
      const got = sealed(await graviola.encapsulate(theirs.ek));
      expect(hex(KEM.impl.decapsulate(got.ct, theirs.dk)), `key ${i}`).toBe(hex(got.ss));
      // The page encapsulates to graviola's key; graviola decapsulates.
      const sent = KEM.impl.encapsulate(theirs.ek, random(32));
      expect(await graviola.decapsulate(theirs.id, sent.cipherText), `key ${i}`).toBe(hex(sent.sharedSecret));
    }
  });

  it("is the other side's ML-KEM in X25519MLKEM768, through /tls's clientShare, serverRespond and clientFinish", async () => {
    const random = seeded("hybrid");
    for (let i = 0; i < SEEDS; i++) {
      // The page is the client: graviola encapsulates to the ML-KEM part of its share (ML-KEM first in this group), the
      // server's X25519 part is the page's, and clientFinish puts the shared secret together in the group's order.
      const keys = clientShare("X25519MLKEM768", random);
      const ek = keys.share.subarray(0, KEM.ek);
      const kem = sealed(await graviola.encapsulate(ek, random(32)));
      const server = ecdhKeyPair(X25519MLKEM768.ecdh, random);
      const done = clientFinish(keys, new Uint8Array([...kem.ct, ...server.share]));
      expect(hex(done.kemSharedSecret!), `client ${i}`).toBe(hex(kem.ss));
      expect(hex(done.sharedSecret.subarray(0, 32))).toBe(hex(kem.ss));
      // The page is the server: graviola's encapsulation key goes in the client's share, serverRespond checks it and
      // encapsulates to it, and graviola decapsulates the ciphertext part of the server's share.
      const seed = random(64);
      const theirs = await graviola.keygen(seed);
      const client = ecdhKeyPair(X25519MLKEM768.ecdh, random);
      const answer = serverRespond("X25519MLKEM768", new Uint8Array([...theirs.ek, ...client.share]), random);
      expect(await graviola.decapsulate(seed, answer.share.subarray(0, KEM.ct)), `server ${i}`).toBe(hex(answer.kemSharedSecret!));
    }
  });

  it("gives both sides J(z || c) for a changed ciphertext, not the shared secret", async () => {
    const random = seeded("reject");
    for (let i = 0; i < SEEDS; i++) {
      const seed = random(64);
      const keys = KEM.impl.keygen(seed);
      const { cipherText, sharedSecret } = KEM.impl.encapsulate(keys.publicKey, random(32));
      const changed = Uint8Array.from(cipherText);
      changed[(i * 53) % changed.length] ^= 1 << (i % 8);
      // FIPS 203 Algorithm 18, line 7: K-bar = J(z || c), z the last 32 bytes of the seed.
      const rejection = j(seed.subarray(32), changed);
      expect(await graviola.decapsulate(seed, changed), `change ${i}`).toBe(rejection);
      expect(hex(KEM.impl.decapsulate(changed, keys.secretKey)), `change ${i}`).toBe(rejection);
      expect(rejection).not.toBe(hex(sharedSecret));
    }
  });

  it("refuses, as the page and @noble/post-quantum do, an encapsulation key with a coefficient of q or more", async () => {
    const random = seeded("refuse");
    const keys = KEM.impl.keygen(random(64));
    // FIPS 203 section 7.2: the first coefficient of ek set to 4095, which is not below q = 3329.
    const badEk = Uint8Array.from(keys.publicKey);
    badEk[0] = 0xff;
    badEk[1] |= 0x0f;
    expect(() => encapsulationKeyCheck(badEk, KEM)).toThrow(TlsAlert);
    expect(() => serverRespond("X25519MLKEM768", new Uint8Array([...badEk, ...ecdhKeyPair(X25519MLKEM768.ecdh, random).share]), random))
      .toThrow(/illegal_parameter: coefficient 0 of the encapsulation key is 4095/);
    expect(() => KEM.impl.encapsulate(badEk, random(32))).toThrow();
    expect(await graviola.encapsulate(badEk, random(32))).toEqual({ error: "OutOfRange" });
    expect(await graviola.encapsulate(badEk)).toEqual({ error: "OutOfRange" });
  });
});
