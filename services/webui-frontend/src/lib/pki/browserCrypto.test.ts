/**
 * The comparison with the browser's own ML-DSA and ML-KEM (checklist rows 4.4f.16 and 4.4g.12), run here against a
 * stand-in for the browser's SubtleCrypto. Node has no ML-DSA or ML-KEM in its Web Cryptography API, so the stand-in
 * implements the WICG surface with @noble/post-quantum itself: the checks must all pass against it, and each must go
 * red when the stand-in is broken in the one way that check is there to find. Against Chrome itself the comparison
 * runs in scripts/spa_tabs_smoke.py's crypto phase.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { browserName, compareMlDsa, compareMlKem, type BrowserRun, type PqSubtle } from "./browserCrypto";

const DSA: Record<string, typeof ml_dsa65> = { "ML-DSA-44": ml_dsa44, "ML-DSA-65": ml_dsa65, "ML-DSA-87": ml_dsa87 };
const KEM: Record<string, typeof ml_kem768> = { "ML-KEM-768": ml_kem768, "ML-KEM-1024": ml_kem1024 };

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`browser crypto/${label}/${n++}`), { dkLen: len });
}

interface Key { type: "public" | "private"; set: string; seed?: Uint8Array; pub: Uint8Array }

type Defect = "public key from another seed" | "context ignored" | "signs another message" | "random rejection" | "wrong shared secret" | "no ML-DSA-87";

/** The WICG surface, implemented with @noble/post-quantum, optionally broken one way. */
function standIn(defect: Defect | null = null): PqSubtle {
  const random = seeded(`stand-in ${defect}`);
  const make = (set: string, seed: Uint8Array): { publicKey: Key; privateKey: Key } => {
    const pub = (DSA[set] ?? KEM[set]).keygen(seed).publicKey;
    return { publicKey: { type: "public", set, pub }, privateKey: { type: "private", set, seed, pub } };
  };
  return {
    async generateKey({ name }) {
      if (defect === "no ML-DSA-87" && name === "ML-DSA-87") throw Object.assign(new Error("Algorithm: Unrecognized name"), { name: "NotSupportedError" });
      if (!DSA[name] && !KEM[name]) throw Object.assign(new Error("Algorithm: Unrecognized name"), { name: "NotSupportedError" });
      return make(name, random(DSA[name] ? 32 : 64));
    },
    async importKey(format, data, { name }) {
      if (format === "raw-seed") return make(name, data).privateKey;
      return { type: "public", set: name, pub: data } satisfies Key;
    },
    async exportKey(format, key) {
      const k = key as Key;
      if (format === "raw-seed") return k.seed!.slice().buffer;
      if (defect === "public key from another seed") return (DSA[k.set] ?? KEM[k.set]).keygen(random(DSA[k.set] ? 32 : 64)).publicKey.slice().buffer;
      return k.pub.slice().buffer;
    },
    async sign({ name, context }, key, data) {
      const k = key as Key;
      const msg = defect === "signs another message" ? new Uint8Array([...data, 0]) : data;
      const ctx = defect === "context ignored" ? undefined : context;
      return DSA[name].sign(msg, DSA[name].keygen(k.seed!).secretKey, ctx ? { context: ctx } : {}).slice().buffer;
    },
    async verify({ name, context }, key, signature, data) {
      const ctx = defect === "context ignored" ? undefined : context;
      return DSA[name].verify(signature, data, (key as Key).pub, ctx ? { context: ctx } : {});
    },
    async encapsulateBits({ name }, key) {
      const e = KEM[name].encapsulate((key as Key).pub);
      return { ciphertext: e.cipherText.slice().buffer, sharedKey: e.sharedSecret.slice().buffer };
    },
    async decapsulateBits({ name }, key, ciphertext) {
      const k = key as Key;
      const out = KEM[name].decapsulate(ciphertext, KEM[name].keygen(k.seed!).secretKey);
      if (defect === "wrong shared secret") out[0] ^= 1;
      if (defect === "random rejection") {
        // FIPS 203 section 6.3: a ciphertext that does not re-encrypt gives K-bar = J(z || c), J being SHAKE256 to 32
        // bytes and z the last 32 bytes of the seed. Answer that case with anything else.
        const rejection = shake256(new Uint8Array([...k.seed!.subarray(32), ...ciphertext]), { dkLen: 32 });
        if (out.every((b, i) => b === rejection[i])) return random(32).slice().buffer;
      }
      return out.slice().buffer;
    },
  };
}

const failing = (r: BrowserRun) => (r.available ? r.checks.filter((c) => !c.pass).map((c) => `${c.set}: ${c.name}`) : [`unavailable: ${r.missing}`]);

describe("ML-DSA against a stand-in browser", () => {
  it("passes all five checks for each of the three sets when the stand-in is right", async () => {
    const r = await compareMlDsa(standIn(), seeded("dsa ok"));
    expect(r.available).toBe(true);
    if (!r.available) return;
    expect(r.checks).toHaveLength(15);
    expect(failing(r)).toEqual([]);
    expect(new Set(r.checks.map((c) => c.set))).toEqual(new Set(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]));
  });

  const KEY = "@noble/post-quantum makes the browser's public key from the browser's seed";
  const CONTEXT = "under a context, each side's signature verifies on the other with that context and fails without it";
  const BROWSER_SIGNS = "the browser's signature, from @noble/post-quantum's seed, verifies with @noble/post-quantum";
  it.each([
    ["public key from another seed", [KEY]],
    ["context ignored", [CONTEXT]],
    // Its signatures under a context are over another message too.
    ["signs another message", [BROWSER_SIGNS, CONTEXT]],
  ] as const)("a stand-in whose %s fails exactly the checks that find it", async (defect, checks) => {
    const r = await compareMlDsa(standIn(defect), seeded(`dsa ${defect}`), ["ML-DSA-65"]);
    expect(failing(r)).toEqual(checks.map((c) => `ML-DSA-65: ${c}`));
  });

  it("says which set a browser lacks, and compares nothing", async () => {
    const r = await compareMlDsa(standIn("no ML-DSA-87"), seeded("dsa missing"));
    expect(r).toMatchObject({ available: false, missing: "ML-DSA-87" });
    if (!r.available) expect(r.why).toMatch(/NotSupportedError/);
    expect(await compareMlDsa(null, seeded("no subtle"))).toMatchObject({ available: false, missing: "ML-DSA-44" });
  });
});

describe("ML-KEM against a stand-in browser", () => {
  it("passes all five checks for ML-KEM-768 and ML-KEM-1024 when the stand-in is right", async () => {
    const r = await compareMlKem(standIn(), seeded("kem ok"));
    expect(r.available).toBe(true);
    if (!r.available) return;
    expect(r.checks).toHaveLength(10);
    expect(failing(r)).toEqual([]);
  });

  it("a stand-in whose public key comes from another seed fails the key check and what depends on that key", async () => {
    const r = await compareMlKem(standIn("public key from another seed"), seeded("kem seed"), ["ML-KEM-768"]);
    expect(failing(r)).toContain("ML-KEM-768: @noble/post-quantum makes the browser's public key from the browser's seed");
  });

  it("a stand-in that gets the shared secret wrong fails both directions and the imported key", async () => {
    const r = await compareMlKem(standIn("wrong shared secret"), seeded("kem wrong"), ["ML-KEM-768"]);
    expect(failing(r)).toEqual([
      "ML-KEM-768: @noble/post-quantum's ciphertext decapsulates in the browser to @noble/post-quantum's shared secret",
      "ML-KEM-768: a key @noble/post-quantum made, imported into the browser by its seed and its public key, works both ways",
      "ML-KEM-768: a changed ciphertext gives both the same implicit-rejection value, not the shared secret",
    ]);
  });

  it("a stand-in that answers a changed ciphertext with anything but FIPS 203's rejection value fails that check alone", async () => {
    const r = await compareMlKem(standIn("random rejection"), seeded("kem reject"), ["ML-KEM-768"]);
    expect(failing(r)).toEqual(["ML-KEM-768: a changed ciphertext gives both the same implicit-rejection value, not the shared secret"]);
  });
});

describe("the browser's name", () => {
  // The user agents are cut to their major versions: a four-part version reads as an IPv4 address to the
  // repository's publication check, and the name needs only the major version.
  it("names Chrome and Edge by their major version, and nothing else", () => {
    expect(browserName("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157 Safari/537.36")).toBe("Chrome 157");
    expect(browserName("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157 Safari/537.36 Edg/157")).toBe("Edge 157");
    expect(browserName("Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0")).toBeNull();
  });
});
