/**
 * The Key Lab: the keys a /cv-qkd run can make, as a small simulated key manager.
 *
 * This is the page's own simulation, and nothing here is a real key manager: no key is sent anywhere, the bytes are
 * derived from the run's own seeded generator, and a reader can see and copy them. What it models is the shape the
 * published implementations use, so the two consumer pages (/tls's external PSK and /e2e's QKD layer) can take a key
 * by its ID instead of a fixed test value:
 *
 *   - ETSI GS QKD 014's Get Key returns a Key Container, {"keys": [{"key_ID", "key"}]}, its key Base64 and its
 *     length in bits (A. C. H. Chen, arXiv:2611.38056v1, section IV and Figs. 10 to 12, a QKD-256 case: a 256-bit
 *     shared secret and a UUID Key ID written as a 36-character string);
 *   - a QKD key handed to TLS is a small fixed-size key: the KME of T. Prevost, B. Martin and O. Alibart,
 *     arXiv:2506.19409v1, "cuts them into sections of 32 bytes" (section 3.1) and their TLS-QKD's key size is
 *     "fixed to 256 bits" (section 3.2.8). Theirs is a custom TLS 1.3 extension, not RFC 9257's external PSK ("we
 *     do not rely on this standard"); RFC 9257 section 6 is the external-PSK guidance /tls follows: at least 128 bits,
 *     from at least 128 bits of entropy;
 *   - the QKD shared secrets compared in the first source are 128, 192 and 256 bits (arXiv:2611.38056v1, section IV A).
 *
 * Everything is a pure function of the run's seed, the block and a key index, under a domain-separation label that
 * names the template, so the same inputs give the same key and a different template gives a different one.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";

/** How a template turns the run's seed into the key's bits. */
export type Kdf = "sha256" | "hkdf-sha256" | "hkdf-sha384";
/** How a key's ID is written, after ETSI 014's Key ID and RFC 9257's identity. */
export type IdForm = "uuid" | "seq" | "hex16";

export interface KeyTemplate {
  id: string;
  label: string;
  /** The key's length in bits, the unit ETSI 014's `size` and the source papers use. */
  keyBits: number;
  kdf: Kdf;
  idForm: IdForm;
  /** One key serves one use, as RFC 9257 section 4.2 suggests for a short life; false lets it be taken again. */
  singleUse: boolean;
  /** A key stops being offered this many blocks after it was made; null keeps it. */
  expiryBlocks: number | null;
  /** A reader-made template, kept in the page's own state. */
  readerMade?: boolean;
}

/** The four templates the page offers, named for what they follow. */
export const KEY_TEMPLATES: readonly KeyTemplate[] = Object.freeze([
  { id: "etsi014-256", label: "ETSI GS QKD 014: a 256-bit key, Key Container, one use", keyBits: 256, kdf: "sha256",
    idForm: "uuid", singleUse: true, expiryBlocks: null },
  { id: "rfc9257-psk-256", label: "RFC 9257 external PSK: 256 bits, identity, one use", keyBits: 256, kdf: "sha256",
    idForm: "hex16", singleUse: true, expiryBlocks: null },
  { id: "raw-128", label: "A 128-bit raw key (the smallest secret the sources compare)", keyBits: 128, kdf: "sha256",
    idForm: "seq", singleUse: true, expiryBlocks: null },
  { id: "hkdf-384", label: "HKDF-SHA384: a 384-bit key stretched from the run's seed", keyBits: 384, kdf: "hkdf-sha384",
    idForm: "uuid", singleUse: true, expiryBlocks: null },
]);

export const KEY_BITS_CHOICES = [128, 192, 256, 384, 512, 1024] as const;
export const KDF_CHOICES: readonly Kdf[] = ["sha256", "hkdf-sha256", "hkdf-sha384"];
export const ID_FORM_CHOICES: readonly IdForm[] = ["uuid", "seq", "hex16"];
export const KEYS_PER_BLOCK_MAX = 4096;
export const POOL_MAX = 4096;
export const EXPIRY_MAX = 100000;

/** What the reader sets; a template fills these when chosen, and the inputs override them until the template changes. */
export interface KeyLabSettings {
  templateId: string;
  keyBits: number;
  kdf: Kdf;
  idForm: IdForm;
  singleUse: boolean;
  expiryBlocks: number | null;
  /** How many keys a block adds: "counted" takes floor(countedBits / keyBits), "fixed" takes keysPerBlock. */
  source: "counted" | "fixed";
  keysPerBlock: number;
  /** A cap on the pool, so a long run cannot grow it without bound. */
  poolMax: number;
}

export const KEYLAB_DEFAULTS: Readonly<KeyLabSettings> = Object.freeze({
  templateId: KEY_TEMPLATES[0].id, keyBits: 256, kdf: "sha256", idForm: "uuid", singleUse: true,
  expiryBlocks: null, source: "counted", keysPerBlock: 1, poolMax: 256,
});

/** A key the run has made, by the ID a consumer names it with. */
export interface PoolKey {
  keyId: string;
  bits: number;
  /** The template and derivation the key was made under: the bytes do not move when the settings afterwards do. */
  templateId: string;
  kdf: Kdf;
  /** The run's seed, kept so the bytes can be derived again rather than stored. */
  seed: number;
  block: number;
  index: number;
  used: number;
  madeAtBlock: number;
}

export interface KeyLabState {
  settings: KeyLabSettings;
  templates: KeyTemplate[];
  keys: PoolKey[];
  /** The last block counted into the pool, and what it added. */
  last: { seed: number; block: number; countedBits: number; added: number } | null;
  /** The reader's own templates, by id, kept apart from the four presets. */
  readerTemplates: KeyTemplate[];
}

export const EMPTY_KEYLAB: KeyLabState = Object.freeze({
  settings: KEYLAB_DEFAULTS, templates: [...KEY_TEMPLATES], keys: [], last: null, readerTemplates: [],
});

const enc = new TextEncoder();
const toBytes = (s: string) => enc.encode(s);

/** The label a template's keys are derived under: the template's id, so two templates never give the same key. */
const deriveLabel = (t: Pick<KeyLabSettings, "templateId" | "kdf">) => toBytes(`pqc-qkd-keylab|${t.templateId}|${t.kdf}`);

/**
 * The key's bytes: SHA-256 of the label, seed, block and index, or HKDF over them, cut to the key's length.
 * A plain digest cannot make more than its own length, so a length past 32 bytes (48 for SHA-384) needs a KDF.
 */
export function deriveKeyBytes(seed: number, block: number, index: number, s: Pick<KeyLabSettings, "templateId" | "kdf" | "keyBits">): Uint8Array {
  const ikm = toBytes(`${seed}|${block}|${index}`);
  const salt = deriveLabel(s);
  const n = Math.ceil(s.keyBits / 8);
  if (s.kdf === "sha256") {
    if (n > 32) throw new Error(`a SHA-256 template cannot make ${s.keyBits} bits; choose HKDF`);
    const both = new Uint8Array(salt.length + ikm.length);
    both.set(salt, 0); both.set(ikm, salt.length);
    return sha256(both).subarray(0, n);
  }
  const hash = s.kdf === "hkdf-sha384" ? sha384 : sha256;
  return hkdf(hash, ikm, salt, toBytes("key"), n);
}

/** The ID a key is named by: a UUID-like 36 bytes of hex digits, the block and a sequence number, or 16 hex digits. */
export function keyIdFor(seed: number, block: number, index: number, form: IdForm): string {
  const digest = sha256(toBytes(`pqc-qkd-keylab-id|${seed}|${block}|${index}`));
  const hex = Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
  if (form === "seq") return `key-${block}-${index + 1}`;
  if (form === "hex16") return hex.slice(0, 16);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/** Settings a template fills: choosing a template overwrites the inputs with its own. */
export function settingsOfTemplate(t: KeyTemplate): KeyLabSettings {
  // A template that a reader saved before 2026-12-31 can ask SHA-256 for more than it gives.
  return withSetting({ ...KEYLAB_DEFAULTS, templateId: t.id, keyBits: t.keyBits, kdf: t.kdf, idForm: t.idForm,
    singleUse: t.singleUse, expiryBlocks: t.expiryBlocks }, {});
}

const SHA256_BITS = 256;
/** Whether the derivation can make a key of that length: a plain SHA-256 gives 256 bits at most. */
export const canMake = (kdf: Kdf, bits: number): boolean => kdf !== "sha256" || bits <= SHA256_BITS;

/** The settings with one of them changed. A key too long for SHA-256 takes HKDF-SHA256; SHA-256 chosen again shortens it. */
export function withSetting(s: KeyLabSettings, patch: Partial<KeyLabSettings>): KeyLabSettings {
  const next = { ...s, ...patch };
  if (canMake(next.kdf, next.keyBits)) return next;
  return patch.kdf ? { ...next, keyBits: SHA256_BITS } : { ...next, kdf: "hkdf-sha256" };
}

/** How many keys a block adds under the settings: the counted bits divided by the key's length, or a fixed number. */
export function keysFromBlock(countedBits: number, s: Pick<KeyLabSettings, "source" | "keysPerBlock" | "keyBits">): number {
  if (!Number.isFinite(countedBits) || countedBits <= 0) return 0;
  if (s.source === "fixed") return Math.min(Math.floor(s.keysPerBlock), KEYS_PER_BLOCK_MAX);
  return Math.min(Math.floor(countedBits / s.keyBits), KEYS_PER_BLOCK_MAX);
}

/**
 * Count a block into the pool: add its keys, drop the expired ones, and keep at most poolMax, oldest first.
 * The same block counted twice is a no-op: a run's block is counted once.
 */
export function addBlockKeys(state: KeyLabState, seed: number, block: number, countedBits: number): KeyLabState {
  const s = state.settings;
  if (state.last && state.last.seed === seed && state.last.block === block) return state;
  const n = keysFromBlock(countedBits, s);
  const fresh: PoolKey[] = [];
  for (let i = 0; i < n; i++) {
    fresh.push({ keyId: keyIdFor(seed, block, i, s.idForm), bits: s.keyBits, templateId: s.templateId, kdf: s.kdf,
      seed, block, index: i, used: 0, madeAtBlock: block });
  }
  const kept = [...state.keys, ...fresh]
    .filter((k) => s.expiryBlocks === null || block - k.madeAtBlock <= s.expiryBlocks)
    .slice(-Math.max(1, Math.min(s.poolMax, POOL_MAX)));
  return { ...state, keys: kept, last: { seed, block, countedBits, added: n } };
}

/** The key a consumer takes: by ID, or any one still offering itself; single-use keys leave after one take. */
export function consumeKey(state: KeyLabState, currentBlock: number, keyId?: string): { state: KeyLabState; key: PoolKey | null } {
  const live = state.keys.filter((k) => state.settings.expiryBlocks === null || currentBlock - k.madeAtBlock <= state.settings.expiryBlocks);
  const k = keyId ? live.find((x) => x.keyId === keyId && (state.settings.singleUse ? x.used === 0 : true)) : live.find((x) => state.settings.singleUse ? x.used === 0 : true);
  if (!k) return { state: { ...state, keys: live }, key: null };
  const keys = state.settings.singleUse
    ? live.filter((x) => x !== k)
    : live.map((x) => (x === k ? { ...x, used: x.used + 1 } : x));
  return { state: { ...state, keys }, key: k };
}

/** The key's bytes, recovered from the pool entry and the settings in force when it was taken. */
export function bytesOf(pool: Pick<PoolKey, "seed" | "block" | "index" | "templateId" | "kdf" | "bits">,
                         fallback?: Pick<KeyLabSettings, "templateId" | "kdf" | "keyBits">): Uint8Array {
  const s = pool.templateId ? { templateId: pool.templateId, kdf: pool.kdf, keyBits: pool.bits } : fallback!;
  return deriveKeyBytes(pool.seed, pool.block, pool.index, s);
}

/** ETSI GS QKD 014's Key Container, the form Chen's Figs. 10 to 12 print: Base64 keys under their Key IDs. */
export function containerOf(state: KeyLabState, keyIds?: string[]): { keys: { key_ID: string; key: string }[] } {
  const wanted = keyIds ? state.keys.filter((k) => keyIds.includes(k.keyId)) : state.keys;
  return {
    keys: wanted.map((k) => ({
      key_ID: k.keyId,
      key: btoa(String.fromCharCode(...bytesOf(k))),
    })),
  };
}

/** The external PSK a consumer uses: its identity (the Key ID) and its key, as /tls's PSK panel takes them. */
export function pskOf(state: KeyLabState, k: PoolKey): { identity: Uint8Array; key: Uint8Array } {
  return { identity: toBytes(`keylab:${k.keyId}`), key: bytesOf(k) };
}

/** The pool a page shows: its live keys with their length, ID and taken count. */
export function liveKeys(state: KeyLabState, currentBlock: number): PoolKey[] {
  return state.keys.filter((k) => state.settings.expiryBlocks === null || currentBlock - k.madeAtBlock <= state.settings.expiryBlocks);
}
