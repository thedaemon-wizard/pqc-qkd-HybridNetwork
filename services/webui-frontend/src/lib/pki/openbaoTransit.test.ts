/**
 * OpenBao 2.7.3's Transit secrets engine and the page's ML-DSA, both ways (checklist row 4.4h.66), against a
 * `bao server -dev` in OpenBao's own image of 2.7.3 (the CI job openbao). Transit's ML-DSA (its 2.7.0) signs pure
 * ML-DSA with the empty context, through Go 1.27's crypto/mldsa: what /ca's certificates, requests and CRLs carry, and
 * what the page's verifyMlDsa checks.
 *
 * - Transit makes an ML-DSA-65 key and signs a message. The page reads the key Transit exports as an RFC 9881
 *   SubjectPublicKeyInfo (export/public-key, PEM), its AlgorithmIdentifier without parameters, to the bytes Transit
 *   gives raw (keys/<name>); verifyMlDsa accepts the signature under it, and refuses it with one byte changed or under
 *   a context other than the empty one.
 * - The page makes an ML-DSA-65 key from a seed and signs a message with it. Transit imports the public key alone, as
 *   a PEM SubjectPublicKeyInfo the page encodes, verifies the page's signature, and refuses it with one byte changed.
 * - Transit imports the page's private key, wrapped as its import asks (an ephemeral AES-256 key under Transit's RSA
 *   wrapping key with RSA-OAEP and SHA-256, and the key under the ephemeral one with AES key wrap with padding, RFC
 *   5649). In the seed form of RFC 9881 section 6 it takes the key: its public key is the page's, it verifies the
 *   page's signature, and the page verifies what Transit signs with it. The same key in the expandedKey and both forms
 *   it refuses, with the messages of Go 1.27's crypto/x509, which reads the seed form of an ML-DSA PKCS #8 key alone
 *   (pinned below). RFC 9881 section 6 lets any of the three forms be used, the seed form RECOMMENDED, and the page
 *   reads all three (row 4.4f.2).
 *
 * Runs only with OPENBAO_DEV_ADDR and OPENBAO_DEV_TOKEN set. Before it changes anything it asks the server
 * (sys/seal-status) and stops unless it reports version 2.7.3 and in-memory storage, so that a real OpenBao named by
 * mistake is left alone. Each run mounts Transit at a fresh path, with fresh keys.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { constants, publicEncrypt, randomBytes } from "node:crypto";
import { aeskwp } from "@noble/ciphers/aes.js";
import { mlDsaParty } from "./build";
import { bitString, decode, expect as expectTag, fromBase64, integer, octetString, oid, pemBlocks, readBitStringBytes, seq, TAG,
  tlv, toPem } from "./der";
import { checkPrivateKey, mlDsaSet, readMlDsaAlgorithm, readPrivateKeyInfo, verifyMlDsa } from "./mldsaKeys";

const ADDR = (process.env.OPENBAO_DEV_ADDR ?? "").replace(/\/$/, "");
const TOKEN = process.env.OPENBAO_DEV_TOKEN ?? "";
const ML_DSA_65 = mlDsaSet("2.16.840.1.101.3.4.3.18");

interface Reply {
  status: number;
  data: Record<string, unknown>;
  errors: string[];
}

async function bao(method: string, path: string, body?: unknown): Promise<Reply> {
  const res = await fetch(`${ADDR}/v1/${path}`, { method, headers: { "X-Vault-Token": TOKEN, "Content-Type": "application/json" },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  const text = await res.text();
  const json = text ? JSON.parse(text) as { data?: Record<string, unknown>; errors?: string[] } : {};
  return { status: res.status, data: json.data ?? {}, errors: json.errors ?? [] };
}

async function ok(method: string, path: string, body?: unknown): Promise<Record<string, unknown>> {
  const r = await bao(method, path, body);
  if (r.status >= 300) throw new Error(`${method} ${path}: HTTP ${r.status}: ${r.errors.join("; ")}`);
  return r.data;
}

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
const message = (what: string) => new TextEncoder().encode(`${what}, for OpenBao's Transit, ${new Date().toISOString()}`);
/** One byte changed in the middle. */
const changed = (b: Uint8Array) => {
  const c = Uint8Array.from(b);
  c[c.length >> 1] ^= 0x01;
  return c;
};

/** An ML-DSA SubjectPublicKeyInfo as the page reads one: RFC 9881 section 2's AlgorithmIdentifier, then the key. */
function readMlDsaSpki(der: Uint8Array) {
  const [algId, key] = expectTag(decode(der), TAG.SEQUENCE, "SubjectPublicKeyInfo").children;
  return { set: readMlDsaAlgorithm(algId), publicKey: readBitStringBytes(key) };
}

/** RFC 9881 section 6's three forms of an ML-DSA-65 private key, each in a OneAsymmetricKey (version 0). */
function privateKeyInfo(form: "seed" | "expanded" | "both", seed: Uint8Array): Uint8Array {
  const expanded = ML_DSA_65.impl.keygen(seed).secretKey;
  const inner = form === "seed" ? tlv(0x80, seed) : form === "expanded" ? octetString(expanded) : seq(octetString(seed), octetString(expanded));
  return seq(integer(0), seq(oid(ML_DSA_65.oid)), octetString(inner));
}

describe.skipIf(!ADDR || !TOKEN)("OpenBao 2.7.3's Transit and the page's ML-DSA, both ways", () => {
  let mount = "";

  async function sign(key: string, msg: Uint8Array): Promise<Uint8Array> {
    const signature = (await ok("POST", `${mount}/sign/${key}`, { input: b64(msg) })).signature as string;
    expect(signature).toMatch(/^vault:v1:/);
    return fromBase64(signature.slice("vault:v1:".length));
  }

  async function verify(key: string, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
    return (await ok("POST", `${mount}/verify/${key}`, { input: b64(msg), signature: `vault:v1:${b64(sig)}` })).valid as boolean;
  }

  async function rawPublicKey(key: string): Promise<Uint8Array> {
    const keys = (await ok("GET", `${mount}/keys/${key}`)).keys as Record<string, { public_key: string }>;
    return fromBase64(keys["1"].public_key);
  }

  /** The import of a private key, wrapped as Transit asks: the key under an ephemeral AES-256 key, which goes under Transit's RSA key. */
  async function importPrivateKey(key: string, pkcs8: Uint8Array): Promise<Reply> {
    const wrapping = (await ok("GET", `${mount}/wrapping_key`)).public_key as string;
    const ephemeral = randomBytes(32);
    const wrappedEphemeral = publicEncrypt({ key: wrapping, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, ephemeral);
    const wrappedKey = aeskwp(ephemeral).encrypt(pkcs8);
    return bao("POST", `${mount}/keys/${key}/import`, { type: "mldsa-65", hash_function: "SHA256",
      ciphertext: Buffer.concat([wrappedEphemeral, wrappedKey]).toString("base64") });
  }

  beforeAll(async () => {
    const status = await (await fetch(`${ADDR}/v1/sys/seal-status`)).json() as Record<string, unknown>;
    if (status.version !== "2.7.3" || status.storage_type !== "inmem" || status.sealed !== false) {
      throw new Error(`not an unsealed in-memory dev server of OpenBao 2.7.3 (version ${String(status.version)}, storage `
        + `${String(status.storage_type)}): left alone`);
    }
    mount = `lab-transit-${randomBytes(4).toString("hex")}`;
    await ok("POST", `sys/mounts/${mount}`, { type: "transit" });
  });

  it("Transit's ML-DSA-65 signature verifies under the key it exports, which the page reads; not with a changed byte or another context", async () => {
    await ok("POST", `${mount}/keys/transit-made`, { type: "mldsa-65" });
    const raw = await rawPublicKey("transit-made");
    const pem = ((await ok("GET", `${mount}/export/public-key/transit-made/latest?format=pem`)).keys as Record<string, string>)["1"];
    const spki = readMlDsaSpki(pemBlocks(pem, "PUBLIC KEY")[0]);
    expect([spki.set.name, spki.publicKey]).toEqual(["ML-DSA-65", raw]);
    const msg = message("Signed by Transit");
    const sig = await sign("transit-made", msg);
    expect(sig.length).toBe(ML_DSA_65.sigBytes);
    expect(verifyMlDsa(ML_DSA_65, spki.publicKey, msg, sig)).toBe(true);
    expect(verifyMlDsa(ML_DSA_65, spki.publicKey, msg, changed(sig))).toBe(false);
    expect(verifyMlDsa(ML_DSA_65, spki.publicKey, msg, sig, new TextEncoder().encode("lab"))).toBe(false);
    expect(await verify("transit-made", msg, sig)).toBe(true);
  });

  it("Transit, given the page's public key alone, verifies the page's ML-DSA-65 signature, and refuses it with a changed byte", async () => {
    const page = mlDsaParty("ML-DSA-65", "OpenBao Transit check (simulated)", () => randomBytes(32));
    const spki = seq(seq(oid(ML_DSA_65.oid)), bitString(page.publicKey));
    await ok("POST", `${mount}/keys/page-public/import`, { type: "mldsa-65", public_key: toPem("PUBLIC KEY", spki) });
    expect(await rawPublicKey("page-public")).toEqual(page.publicKey);
    const msg = message("Signed by the page");
    const sig = page.signNow(msg);
    expect(await verify("page-public", msg, sig)).toBe(true);
    expect(await verify("page-public", msg, changed(sig))).toBe(false);
  });

  it("Transit takes the page's private key in RFC 9881's seed form: the page's public key, and each verifies the other's signature", async () => {
    const seed = randomBytes(32);
    const page = mlDsaParty("ML-DSA-65", "OpenBao Transit check (simulated)", () => seed);
    const pkcs8 = privateKeyInfo("seed", seed);
    expect(checkPrivateKey(readPrivateKeyInfo(pkcs8)).publicKey).toEqual(page.publicKey);
    const r = await importPrivateKey("page-seed", pkcs8);
    expect([r.status, r.errors]).toEqual([204, []]);
    expect(await rawPublicKey("page-seed")).toEqual(page.publicKey);
    const fromPage = message("Signed by the page");
    expect(await verify("page-seed", fromPage, page.signNow(fromPage))).toBe(true);
    const fromTransit = message("Signed by Transit with the page's key");
    const sig = await sign("page-seed", fromTransit);
    expect(verifyMlDsa(ML_DSA_65, page.publicKey, fromTransit, sig)).toBe(true);
    expect(verifyMlDsa(ML_DSA_65, page.publicKey, fromTransit, changed(sig))).toBe(false);
  });

  // OpenBao answers both refusals with HTTP 500, an internal error, for a key it was given: pinned as it is.
  it("Transit refuses the same key in the expandedKey and both forms, with Go 1.27's crypto/x509 messages; the page reads both", async () => {
    const seed = randomBytes(32);
    const publicKey = ML_DSA_65.impl.keygen(seed).publicKey;
    const expected = {
      expanded: "error importing key: error parsing asymmetric key: x509: semi-expanded ML-DSA private keys without seed are not supported",
      both: "error importing key: error parsing asymmetric key: x509: ML-DSA private keys with both seed and expanded key are not supported, "
        + "use e.g. \"openssl pkey -provparam ml-dsa.output_formats=seed-only\" to convert to a seed-only key",
    };
    for (const form of ["expanded", "both"] as const) {
      const pkcs8 = privateKeyInfo(form, seed);
      const read = checkPrivateKey(readPrivateKeyInfo(pkcs8));
      expect([readPrivateKeyInfo(pkcs8).form, read.checks.every((c) => c.ok), read.publicKey]).toEqual([form, true, publicKey]);
      const r = await importPrivateKey(`page-${form}`, pkcs8);
      expect(r.status, form).toBe(500);
      expect(r.errors.join("\n"), form).toContain(expected[form]);
      expect((await bao("GET", `${mount}/keys/page-${form}`)).status, form).toBe(404);
    }
  });
});
