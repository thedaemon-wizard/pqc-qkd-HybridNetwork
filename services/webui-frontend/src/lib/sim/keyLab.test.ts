/**
 * The Key Lab's pure part (src/lib/sim/keyLab.ts): the keys are the run's own, derived from its seed, and a template
 * only decides how they are derived, how they are named and how they are taken. No key is sent anywhere.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  EMPTY_KEYLAB, KEY_TEMPLATES, KEYLAB_DEFAULTS, addBlockKeys, bytesOf, consumeKey, containerOf, deriveKeyBytes,
  keyIdFor, keysFromBlock, liveKeys, pskOf, settingsOfTemplate, withSetting, KDF_CHOICES, KEY_BITS_CHOICES,
} from "./keyLab";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const SEED = 20261215;

describe("the keys are the run's, derived deterministically", () => {
  it("gives the same bytes for the same seed, block and index, and a different template gives different bytes", () => {
    const s = { ...KEYLAB_DEFAULTS };
    const a = deriveKeyBytes(SEED, 3, 0, s);
    expect(hex(deriveKeyBytes(SEED, 3, 0, s))).toBe(hex(a));
    expect(a.length).toBe(32);
    expect(hex(deriveKeyBytes(SEED, 4, 0, s))).not.toBe(hex(a));
    expect(hex(deriveKeyBytes(SEED, 3, 1, s))).not.toBe(hex(a));
    expect(hex(deriveKeyBytes(SEED, 3, 0, { ...s, templateId: "other-template" }))).not.toBe(hex(a));
  });

  it("makes each template's length: 128, 256 and 384 bits; a plain SHA-256 template refuses more than 256", () => {
    for (const t of KEY_TEMPLATES) {
      const s = settingsOfTemplate(t);
      expect(deriveKeyBytes(SEED, 1, 0, s).length, t.id).toBe(Math.ceil(t.keyBits / 8));
    }
    const s = { ...KEYLAB_DEFAULTS, keyBits: 512 };
    expect(() => deriveKeyBytes(SEED, 1, 0, s)).toThrow(/HKDF/);
    expect(deriveKeyBytes(SEED, 1, 0, { ...s, kdf: "hkdf-sha256" }).length).toBe(64);
    expect(deriveKeyBytes(SEED, 1, 0, { ...s, kdf: "hkdf-sha384" }).length).toBe(64);
  });

  it("never leaves settings whose keys cannot be made, whichever choice comes last", () => {
    for (const keyBits of KEY_BITS_CHOICES) for (const kdf of KDF_CHOICES) {
      const bitsLast = withSetting(withSetting(KEYLAB_DEFAULTS, { kdf }), { keyBits });
      const kdfLast = withSetting(withSetting(KEYLAB_DEFAULTS, { keyBits }), { kdf });
      expect(bitsLast.keyBits, "the choice made last stands").toBe(keyBits);
      expect(kdfLast.kdf, "the choice made last stands").toBe(kdf);
      for (const s of [bitsLast, kdfLast]) expect(deriveKeyBytes(SEED, 1, 0, s).length).toBe(Math.ceil(s.keyBits / 8));
    }
    expect(withSetting(KEYLAB_DEFAULTS, { keyBits: 512 })).toEqual({ ...KEYLAB_DEFAULTS, keyBits: 512, kdf: "hkdf-sha256" });
    expect(withSetting({ ...KEYLAB_DEFAULTS, keyBits: 512, kdf: "hkdf-sha384" }, { kdf: "sha256" })).toEqual(KEYLAB_DEFAULTS);
    expect(settingsOfTemplate({ ...KEY_TEMPLATES[0], id: "reader-long", keyBits: 512, readerMade: true })).toMatchObject({ keyBits: 512, kdf: "hkdf-sha256" });
  });

  it("names a key by the form the template asks for", () => {
    expect(keyIdFor(SEED, 2, 0, "uuid")).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(keyIdFor(SEED, 2, 3, "seq")).toBe("key-2-4");
    expect(keyIdFor(SEED, 2, 0, "hex16")).toMatch(/^[0-9a-f]{16}$/);
    expect(keyIdFor(SEED, 2, 0, "uuid")).toBe(keyIdFor(SEED, 2, 0, "uuid"));
  });
});

describe("a block counts keys into the pool", () => {
  it("takes floor(counted bits / key length), or a fixed number, and caps one block", () => {
    expect(keysFromBlock(1000, { ...KEYLAB_DEFAULTS, keyBits: 256 })).toBe(3);
    expect(keysFromBlock(1000, { ...KEYLAB_DEFAULTS, keyBits: 128 })).toBe(7);
    expect(keysFromBlock(0, { ...KEYLAB_DEFAULTS })).toBe(0);
    expect(keysFromBlock(1e9, { ...KEYLAB_DEFAULTS, keyBits: 128 })).toBeLessThanOrEqual(4096);
    expect(keysFromBlock(1000, { ...KEYLAB_DEFAULTS, source: "fixed", keysPerBlock: 2 })).toBe(2);
    expect(keysFromBlock(1000, { ...KEYLAB_DEFAULTS, source: "fixed", keysPerBlock: 1e9 })).toBeLessThanOrEqual(4096);
  });

  it("counts a block once, keeps the newest poolMax, and drops keys past their expiry", () => {
    let st = addBlockKeys(EMPTY_KEYLAB, SEED, 1, 640); // 2 keys at 256 bits
    expect(st.keys.length).toBe(2);
    expect(st.last).toEqual({ seed: SEED, block: 1, countedBits: 640, added: 2 });
    expect(addBlockKeys(st, SEED, 1, 640)).toEqual(st); // the same block again changes nothing
    st = addBlockKeys(st, SEED, 2, 1280); // 5 more, 7 in all
    expect(st.keys.length).toBe(7);
    st = { ...st, settings: { ...st.settings, poolMax: 3 } };
    st = addBlockKeys(st, SEED, 3, 640);
    expect(st.keys.length).toBe(3);
    expect(st.keys.at(-1)!.block).toBe(3);
  });

  it("expiry counts blocks since the key was made", () => {
    let st = addBlockKeys(EMPTY_KEYLAB, SEED, 1, 512); // 2 keys
    st = { ...st, settings: { ...st.settings, expiryBlocks: 1 } };
    expect(liveKeys(st, 1).length).toBe(2);
    expect(liveKeys(st, 3).length).toBe(0);
    // counting the next block also drops the old keys
    st = addBlockKeys(st, SEED, 3, 256);
    expect(st.keys.length).toBe(1);
  });
});

describe("a consumer takes a key by its ID", () => {
  it("with a single-use template, the key leaves the pool after it is taken and a second take finds nothing", () => {
    let st = addBlockKeys(EMPTY_KEYLAB, SEED, 1, 512);
    const id = st.keys[0].keyId;
    const first = consumeKey(st, 1);
    expect(first.key!.keyId).toBe(id);
    st = first.state;
    expect(st.keys.some((k) => k.keyId === id)).toBe(false);
    expect(consumeKey(st, 1, id).key).toBeNull();
  });

  it("with reuse allowed, the key stays and its count rises", () => {
    let st = addBlockKeys(EMPTY_KEYLAB, SEED, 1, 256);
    st = { ...st, settings: { ...st.settings, singleUse: false } };
    const id = st.keys[0].keyId;
    st = consumeKey(st, 1, id).state;
    st = consumeKey(st, 1, id).state;
    expect(st.keys.find((k) => k.keyId === id)!.used).toBe(2);
  });

  it("does not hand out an expired key", () => {
    let st = addBlockKeys(EMPTY_KEYLAB, SEED, 1, 256);
    st = { ...st, settings: { ...st.settings, expiryBlocks: 0 } };
    expect(consumeKey(st, 2).key).toBeNull();
  });
});

describe("the Key Container and the PSK are the shapes the sources use", () => {
  it("is ETSI 014's container, each key Base64 under its Key ID, and its bytes are the deriver's", () => {
    const st = addBlockKeys(EMPTY_KEYLAB, SEED, 1, 512);
    const c = containerOf(st);
    expect(c.keys.length).toBe(2);
    for (const [i, k] of c.keys.entries()) {
      expect(k.key_ID).toBe(st.keys[i].keyId);
      const raw = Uint8Array.from(atob(k.key), (ch) => ch.charCodeAt(0));
      expect(hex(raw)).toBe(hex(bytesOf(st.keys[i], st.settings)));
      expect(raw.length).toBe(32);
    }
    const one = containerOf(st, [st.keys[1].keyId]);
    expect(one.keys.length).toBe(1);
  });

  it("gives the PSK its identity and its key, at least 128 bits, as RFC 9257 asks", () => {
    const st = addBlockKeys(EMPTY_KEYLAB, SEED, 1, 256);
    const k = st.keys[0];
    const psk = pskOf(st, k);
    expect(new TextDecoder().decode(psk.identity)).toBe(`keylab:${k.keyId}`);
    expect(psk.key.length * 8).toBeGreaterThanOrEqual(128);
    expect(hex(psk.key)).toBe(hex(bytesOf(k, st.settings)));
  });
});

describe("what a tab kept from before", () => {
  afterEach(() => { vi.unstubAllGlobals(); vi.resetModules(); });

  it("drops the keys that cannot be made, which stopped /cv-qkd at every load, and keeps the others", async () => {
    const made = (bits: number, kdf: string, index: number) => ({ keyId: `key-1-${index + 1}`, bits, templateId: "etsi014-256", kdf, seed: SEED, block: 1, index, used: 0, madeAtBlock: 1 });
    const kept = { ...EMPTY_KEYLAB, settings: { ...KEYLAB_DEFAULTS, keyBits: 512 }, keys: [made(512, "sha256", 0), made(256, "sha256", 1), made(512, "hkdf-sha384", 2)] };
    vi.stubGlobal("sessionStorage", { getItem: () => JSON.stringify(kept), setItem: () => undefined });
    vi.resetModules();
    const s = (await import("./keyLabStore")).getKeyLabState();
    expect(s.keys.map((k) => k.keyId)).toEqual(["key-1-2", "key-1-3"]);
    expect(containerOf(s).keys).toHaveLength(2);
    expect(s.settings).toMatchObject({ keyBits: 512, kdf: "hkdf-sha256" });
  });
});
