/**
 * libsodium 1.0.22 (jedisct1/libsodium, ISC), whose crypto_kem_mlkem768_* functions are new in that release, held
 * against /tls's ML-KEM-768: the ML-KEM part of X25519MLKEM768 and SecP256r1MLKEM768 (src/lib/tls/hybrid.ts, which is
 * @noble/post-quantum's ml_kem768 behind the page's own checks of FIPS 203 section 7.2), checklist row 4.4g.40. The
 * library is built from its release tarball by tools/libsodium/build.sh, and tools/libsodium/harness.c answers one line
 * per request.
 *
 * For 20 seeds: the same encapsulation and decapsulation keys from the same d and z (crypto_kem_mlkem768_seed_keypair),
 * the same ciphertext and shared secret from the same m (crypto_kem_mlkem768_enc_deterministic), each side
 * decapsulating the other's ciphertext; libsodium's randomized keypair and encapsulation, which the page decapsulates and
 * encapsulates to; X25519MLKEM768 through /tls's own clientShare, serverRespond and clientFinish with libsodium as the
 * other side's ML-KEM; a changed ciphertext giving both sides J(z || c), FIPS 203 Algorithm 18's implicit-rejection
 * value, computed here a third time; and an encapsulation key with a coefficient of q or more, which the page's check,
 * @noble/post-quantum and libsodium all refuse. One difference is pinned: libsodium's crypto_kem_mlkem768_dec makes no
 * hash check of FIPS 203 section 7.3, so an expanded key whose H(ek) is changed is not refused, and it returns the
 * implicit-rejection value, where the page's check and @noble/post-quantum refuse the key. FIPS 203 section 7.3 lets
 * that key check be made other than by the decapsulating party, with assurance by other means (SP 800-227), and
 * libsodium's documentation advises keeping the seed and remaking the key with crypto_kem_mlkem768_seed_keypair: a
 * difference in where the check is made, not a claim that libsodium departs from FIPS 203. X-Wing, libsodium's
 * crypto_kem_*, is not checked: /tls has no X-Wing.
 *
 * Runs only with LIBSODIUM_HARNESS set to the binary tools/libsodium/build.sh makes (the CI job libsodium).
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { hex } from "../pki/der";
import { checkMlKemPrivateKey, KEM_KEY_CHECK, ML_KEM_BY_NAME, splitExpanded } from "../pki/mlkemKeys";
import { clientFinish, clientShare, ecdhKeyPair, encapsulationKeyCheck, HYBRIDS, serverRespond, TlsAlert } from "./hybrid";

const BIN = process.env.LIBSODIUM_HARNESS ?? "";
const SEEDS = 20;
/** The ML-KEM-768 of /tls's two ML-KEM-768 hybrids: the same object in both. */
const KEM = HYBRIDS.X25519MLKEM768.kem;
const X25519MLKEM768 = HYBRIDS.X25519MLKEM768;

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`libsodium/${label}/${n++}`), { dkLen: len });
}
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const j = (z: Uint8Array, c: Uint8Array) => hex(shake256(new Uint8Array([...z, ...c]), { dkLen: 32 }));

type Sealed = { ct: Uint8Array; ss: Uint8Array } | { error: string };
type Opened = { ss: Uint8Array } | { error: string };

/** The harness's line protocol (tools/libsodium/harness.c): one request a line, one answer a line. */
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

  async version(): Promise<string> {
    const [status, v] = await this.ask("ver");
    expect(status).toBe("ok");
    return v;
  }

  async keygen(seed?: Uint8Array) {
    const [status, ek, dk] = await this.ask(seed ? `kg ${hex(seed)}` : "kgr");
    expect(status, "keygen").toBe("ok");
    return { ek: bytes(ek), dk: bytes(dk) };
  }

  async encapsulate(ek: Uint8Array, m?: Uint8Array): Promise<Sealed> {
    const [status, a, b] = await this.ask(m ? `enc ${hex(ek)} ${hex(m)}` : `encr ${hex(ek)}`);
    return status === "ok" ? { ct: bytes(a), ss: bytes(b) } : { error: a };
  }

  async decapsulate(dk: Uint8Array, ct: Uint8Array): Promise<Opened> {
    const [status, a] = await this.ask(`dec ${hex(dk)} ${hex(ct)}`);
    return status === "ok" ? { ss: bytes(a) } : { error: a };
  }

  close() {
    this.proc.stdin.end();
  }
}

const secretOf = (r: Opened) => ("ss" in r ? hex(r.ss) : `error ${r.error}`);
function sealed(r: Sealed): { ct: Uint8Array; ss: Uint8Array } {
  if ("error" in r) throw new Error(`libsodium refused to encapsulate: ${r.error}`);
  return r;
}

describe.skipIf(!BIN)("libsodium 1.0.22's ML-KEM-768 against /tls's", () => {
  let sodium: Harness;
  beforeAll(() => {
    sodium = new Harness(BIN);
  });
  afterAll(() => sodium.close());

  it("is libsodium 1.0.22", async () => {
    expect(await sodium.version()).toBe("1.0.22");
  });

  it("gives the same keys, ciphertexts and shared secrets from the same seeds, each side decapsulating the other's", async () => {
    const random = seeded("agree");
    for (let i = 0; i < SEEDS; i++) {
      const seed = random(64);
      const m = random(32);
      const mine = KEM.impl.keygen(seed);
      const theirs = await sodium.keygen(seed);
      expect(hex(theirs.ek), `seed ${i}: ek`).toBe(hex(mine.publicKey));
      expect(hex(theirs.dk), `seed ${i}: dk`).toBe(hex(mine.secretKey));
      const sent = KEM.impl.encapsulate(mine.publicKey, m);
      const got = sealed(await sodium.encapsulate(theirs.ek, m));
      expect(hex(got.ct), `seed ${i}: ciphertext`).toBe(hex(sent.cipherText));
      expect(hex(got.ss), `seed ${i}: shared secret`).toBe(hex(sent.sharedSecret));
      expect(secretOf(await sodium.decapsulate(theirs.dk, sent.cipherText))).toBe(hex(sent.sharedSecret));
      expect(hex(KEM.impl.decapsulate(got.ct, mine.secretKey))).toBe(hex(got.ss));
    }
  });

  it("agrees through libsodium's randomized keypair and encapsulation", async () => {
    const random = seeded("random");
    for (let i = 0; i < SEEDS; i++) {
      const theirs = await sodium.keygen();
      encapsulationKeyCheck(theirs.ek, KEM); // the page's FIPS 203 section 7.2 check passes libsodium's key
      // libsodium encapsulates to its own key with its RNG; the page decapsulates with libsodium's dk.
      const got = sealed(await sodium.encapsulate(theirs.ek));
      expect(hex(KEM.impl.decapsulate(got.ct, theirs.dk)), `key ${i}`).toBe(hex(got.ss));
      // The page encapsulates to libsodium's key; libsodium decapsulates.
      const sent = KEM.impl.encapsulate(theirs.ek, random(32));
      expect(secretOf(await sodium.decapsulate(theirs.dk, sent.cipherText)), `key ${i}`).toBe(hex(sent.sharedSecret));
    }
  });

  it("is the other side's ML-KEM in X25519MLKEM768, through /tls's clientShare, serverRespond and clientFinish", async () => {
    const random = seeded("hybrid");
    for (let i = 0; i < SEEDS; i++) {
      // The page is the client: libsodium encapsulates to the ML-KEM part of its share (ML-KEM first in this group), the
      // server's X25519 part is the page's, and clientFinish puts the shared secret together in the group's order.
      const keys = clientShare("X25519MLKEM768", random);
      const ek = keys.share.subarray(0, KEM.ek);
      const kem = sealed(await sodium.encapsulate(ek, random(32)));
      const server = ecdhKeyPair(X25519MLKEM768.ecdh, random);
      const done = clientFinish(keys, new Uint8Array([...kem.ct, ...server.share]));
      expect(hex(done.kemSharedSecret!), `client ${i}`).toBe(hex(kem.ss));
      expect(hex(done.sharedSecret.subarray(0, 32))).toBe(hex(kem.ss));
      // The page is the server: libsodium's encapsulation key goes in the client's share, serverRespond checks it and
      // encapsulates to it, and libsodium decapsulates the ciphertext part of the server's share.
      const theirs = await sodium.keygen(random(64));
      const client = ecdhKeyPair(X25519MLKEM768.ecdh, random);
      const answer = serverRespond("X25519MLKEM768", new Uint8Array([...theirs.ek, ...client.share]), random);
      const opened = await sodium.decapsulate(theirs.dk, answer.share.subarray(0, KEM.ct));
      expect(secretOf(opened), `server ${i}`).toBe(hex(answer.kemSharedSecret!));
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
      expect(secretOf(await sodium.decapsulate(keys.secretKey, changed)), `change ${i}`).toBe(rejection);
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
    expect(await sodium.encapsulate(badEk, random(32))).toEqual({ error: "-1" });
    expect(await sodium.encapsulate(badEk)).toEqual({ error: "-1" });
  });

  it("pinned: libsodium's dec makes no hash check, so it takes an expanded key whose H(ek) is changed and gives J(z || c)", async () => {
    const random = seeded("hash");
    const seed = random(64);
    const keys = KEM.impl.keygen(seed);
    const { cipherText, sharedSecret } = KEM.impl.encapsulate(keys.publicKey, random(32));
    const badDk = Uint8Array.from(keys.secretKey);
    splitExpanded(ML_KEM_BY_NAME["ML-KEM-768"], badDk).h[0] ^= 1; // a view into badDk
    // The page's check and @noble/post-quantum refuse the key (FIPS 203 section 7.3, the hash check).
    const checked = checkMlKemPrivateKey({ set: ML_KEM_BY_NAME["ML-KEM-768"], form: "expanded", expanded: badDk }).checks;
    expect(checked.find((c) => c.name === KEM_KEY_CHECK.hash)?.ok).toBe(false);
    expect(() => KEM.impl.decapsulate(cipherText, badDk)).toThrow();
    // libsodium decapsulates with it: G(m' || h) with the changed h gives another r, the re-encryption differs from c,
    // and it returns the implicit-rejection value rather than an error or the shared secret.
    const theirs = await sodium.decapsulate(badDk, cipherText);
    expect(secretOf(theirs)).toBe(j(seed.subarray(32), cipherText));
    expect(secretOf(theirs)).not.toBe(hex(sharedSecret));
  });
});
