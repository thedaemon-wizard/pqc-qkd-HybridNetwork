/**
 * The page's ML-DSA and ML-KEM (@noble/post-quantum) compared with the browser's own, through the post-quantum
 * algorithms of the Web Cryptography API (WICG, "Modern Algorithms in the Web Cryptography API", a draft community
 * group report; Chrome has them from version 155). The browser's implementation is a second, independent one, so each
 * set is checked both ways, from the same seeds:
 *
 * - keys: the browser makes a key pair, and @noble/post-quantum makes the same public key, byte for byte, from the
 *   seed the browser exports (raw-seed);
 * - ML-DSA (FIPS 204): a key @noble/post-quantum made from a seed is imported into the browser by that seed; the
 *   browser's signature verifies with @noble/post-quantum and @noble/post-quantum's in the browser, under a context
 *   (FIPS 204's ctx) too, where leaving the context out must fail; a changed message fails in both;
 * - ML-KEM (FIPS 203): the browser encapsulates to a key @noble/post-quantum decapsulates, and the reverse, to the same
 *   shared secret; a changed ciphertext gives both the same implicit-rejection value (section 6.3), not the secret.
 *
 * Nothing leaves the tab and nothing is kept. A browser without these algorithms is told apart from a disagreement:
 * the run says which algorithm it lacks and compares nothing. Held by checklist rows 4.4f.16 and 4.4g.12.
 */
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export const ML_DSA_SETS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
export const ML_KEM_SETS = ["ML-KEM-768", "ML-KEM-1024"] as const;
export type MlDsaName = (typeof ML_DSA_SETS)[number];
export type MlKemName = (typeof ML_KEM_SETS)[number];

const DSA = { "ML-DSA-44": ml_dsa44, "ML-DSA-65": ml_dsa65, "ML-DSA-87": ml_dsa87 } as const;
const KEM = { "ML-KEM-768": ml_kem768, "ML-KEM-1024": ml_kem1024 } as const;

/** The part of SubtleCrypto these checks use, with the algorithms the WICG report adds (not yet in TypeScript's DOM types). */
export interface PqSubtle {
  generateKey(algorithm: { name: string }, extractable: boolean, usages: string[]): Promise<{ publicKey: unknown; privateKey: unknown }>;
  importKey(format: "raw-seed" | "raw-public", data: Uint8Array, algorithm: { name: string }, extractable: boolean, usages: string[]): Promise<unknown>;
  exportKey(format: "raw-seed" | "raw-public", key: unknown): Promise<ArrayBuffer>;
  sign(algorithm: { name: string; context?: Uint8Array }, key: unknown, data: Uint8Array): Promise<ArrayBuffer>;
  verify(algorithm: { name: string; context?: Uint8Array }, key: unknown, signature: Uint8Array, data: Uint8Array): Promise<boolean>;
  encapsulateBits(algorithm: { name: string }, key: unknown): Promise<{ ciphertext: ArrayBuffer; sharedKey: ArrayBuffer }>;
  decapsulateBits(algorithm: { name: string }, key: unknown, ciphertext: Uint8Array): Promise<ArrayBuffer>;
}

export interface BrowserCheck {
  set: string;
  name: string;
  pass: boolean;
  detail: string;
}

export type BrowserRun =
  | { available: false; missing: string; why: string }
  | { available: true; checks: BrowserCheck[] };

const utf8 = (s: string) => new TextEncoder().encode(s);
const bytes = (b: ArrayBuffer | Uint8Array) => (b instanceof Uint8Array ? b : new Uint8Array(b));
const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

/** The browser's SubtleCrypto, seen as the post-quantum surface; the checks themselves find out what it lacks. */
export function browserSubtle(): PqSubtle | null {
  const s = globalThis.crypto?.subtle;
  return s ? (s as unknown as PqSubtle) : null;
}

/** Null when the browser makes a key pair for `name`, else what it said. */
async function lacks(subtle: PqSubtle, name: string, usages: string[]): Promise<string | null> {
  try {
    await subtle.generateKey({ name }, true, usages);
    return null;
  } catch (e) {
    return `${(e as Error).name}: ${(e as Error).message}`;
  }
}

/** ML-DSA, each set: the five checks above, against `subtle` (the browser's, or another for the tests). */
export async function compareMlDsa(subtle: PqSubtle | null, random: (n: number) => Uint8Array, sets: readonly MlDsaName[] = ML_DSA_SETS): Promise<BrowserRun> {
  if (!subtle) return { available: false, missing: sets[0], why: "this page has no Web Cryptography API (it needs a secure context)" };
  for (const set of sets) {
    const why = await lacks(subtle, set, ["sign", "verify"]);
    if (why) return { available: false, missing: set, why };
  }
  const checks: BrowserCheck[] = [];
  for (const set of sets) {
    const dsa = DSA[set];
    const alg = { name: set };
    const add = (name: string, pass: boolean, detail: string) => checks.push({ set, name, pass, detail });

    const pair = await subtle.generateKey(alg, true, ["sign", "verify"]);
    const browserSeed = bytes(await subtle.exportKey("raw-seed", pair.privateKey));
    const browserPublic = bytes(await subtle.exportKey("raw-public", pair.publicKey));
    add("@noble/post-quantum makes the browser's public key from the browser's seed",
      equal(dsa.keygen(browserSeed).publicKey, browserPublic), `${browserSeed.length}-byte seed, ${browserPublic.length}-byte key`);

    const seed = random(32);
    const ours = dsa.keygen(seed);
    const signer = await subtle.importKey("raw-seed", seed, alg, false, ["sign"]);
    const verifier = await subtle.importKey("raw-public", ours.publicKey, alg, false, ["verify"]);
    const message = utf8(`The page and the browser, ${set}`);
    const byBrowser = bytes(await subtle.sign(alg, signer, message));
    add("the browser's signature, from @noble/post-quantum's seed, verifies with @noble/post-quantum",
      dsa.verify(byBrowser, message, ours.publicKey), `${byBrowser.length}-byte signature`);
    const byPage = dsa.sign(message, ours.secretKey);
    add("@noble/post-quantum's signature verifies in the browser", await subtle.verify(alg, verifier, byPage, message),
      `${byPage.length}-byte signature`);

    const context = utf8("a context, FIPS 204 ctx");
    const pageWith = dsa.sign(message, ours.secretKey, { context });
    const browserWith = bytes(await subtle.sign({ ...alg, context }, signer, message));
    const pageOk = (await subtle.verify({ ...alg, context }, verifier, pageWith, message)) && !(await subtle.verify(alg, verifier, pageWith, message));
    const browserOk = dsa.verify(browserWith, message, ours.publicKey, { context }) && !dsa.verify(browserWith, message, ours.publicKey);
    add("under a context, each side's signature verifies on the other with that context and fails without it",
      pageOk && browserOk, `${context.length}-byte context`);

    const changed = utf8(`The page and the browser, ${set}!`);
    add("a changed message fails in both", !(await subtle.verify(alg, verifier, byPage, changed)) && !dsa.verify(byBrowser, changed, ours.publicKey),
      "one byte added");
  }
  return { available: true, checks };
}

/** ML-KEM, each set: the five checks above, against `subtle` (the browser's, or another for the tests). */
export async function compareMlKem(subtle: PqSubtle | null, random: (n: number) => Uint8Array, sets: readonly MlKemName[] = ML_KEM_SETS): Promise<BrowserRun> {
  if (!subtle) return { available: false, missing: sets[0], why: "this page has no Web Cryptography API (it needs a secure context)" };
  for (const set of sets) {
    const why = await lacks(subtle, set, ["encapsulateBits", "decapsulateBits"]);
    if (why) return { available: false, missing: set, why };
  }
  const checks: BrowserCheck[] = [];
  for (const set of sets) {
    const kem = KEM[set];
    const alg = { name: set };
    const add = (name: string, pass: boolean, detail: string) => checks.push({ set, name, pass, detail });

    const pair = await subtle.generateKey(alg, true, ["encapsulateBits", "decapsulateBits"]);
    const browserSeed = bytes(await subtle.exportKey("raw-seed", pair.privateKey));
    const browserPublic = bytes(await subtle.exportKey("raw-public", pair.publicKey));
    const fromSeed = kem.keygen(browserSeed);
    add("@noble/post-quantum makes the browser's public key from the browser's seed",
      equal(fromSeed.publicKey, browserPublic), `${browserSeed.length}-byte seed, ${browserPublic.length}-byte key`);

    const toPage = await subtle.encapsulateBits(alg, pair.publicKey);
    const toPageCt = bytes(toPage.ciphertext);
    add("the browser's ciphertext decapsulates with @noble/post-quantum to the browser's shared secret",
      equal(kem.decapsulate(toPageCt, fromSeed.secretKey), bytes(toPage.sharedKey)), `${toPageCt.length}-byte ciphertext`);
    const toBrowser = kem.encapsulate(browserPublic);
    const shared = bytes(await subtle.decapsulateBits(alg, pair.privateKey, toBrowser.cipherText));
    add("@noble/post-quantum's ciphertext decapsulates in the browser to @noble/post-quantum's shared secret",
      equal(shared, toBrowser.sharedSecret), `${toBrowser.sharedSecret.length}-byte shared secret`);

    const seed = random(64);
    const ours = kem.keygen(seed);
    const decapsulator = await subtle.importKey("raw-seed", seed, alg, false, ["decapsulateBits"]);
    const encapsulator = await subtle.importKey("raw-public", ours.publicKey, alg, false, ["encapsulateBits"]);
    const both = await subtle.encapsulateBits(alg, encapsulator);
    const back = kem.encapsulate(ours.publicKey);
    add("a key @noble/post-quantum made, imported into the browser by its seed and its public key, works both ways",
      equal(kem.decapsulate(bytes(both.ciphertext), ours.secretKey), bytes(both.sharedKey))
        && equal(bytes(await subtle.decapsulateBits(alg, decapsulator, back.cipherText)), back.sharedSecret),
      "64-byte seed");

    const changed = Uint8Array.from(toBrowser.cipherText);
    changed[0] ^= 1;
    const rejectedByBrowser = bytes(await subtle.decapsulateBits(alg, pair.privateKey, changed));
    const rejectedByPage = kem.decapsulate(changed, fromSeed.secretKey);
    add("a changed ciphertext gives both the same implicit-rejection value, not the shared secret",
      equal(rejectedByBrowser, rejectedByPage) && !equal(rejectedByPage, toBrowser.sharedSecret), "one bit flipped");
  }
  return { available: true, checks };
}

/** "Chrome 157" or "Edge 157" from the user agent string, when the browser names one of them; null otherwise. */
export function browserName(userAgent: string): string | null {
  const edge = /\bEdg\/(\d+)/.exec(userAgent);
  if (edge) return `Edge ${edge[1]}`;
  const m = /\b(?:Chrome|Chromium)\/(\d+)/.exec(userAgent);
  return m ? `Chrome ${m[1]}` : null;
}
