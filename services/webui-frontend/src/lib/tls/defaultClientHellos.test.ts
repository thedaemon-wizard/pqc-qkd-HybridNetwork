/**
 * What two TLS 1.3 clients built from unreleased commits send by default, read with the page's own ClientHello reader
 * (the CI job mlkem1024x448; tools/s2n-tls/client_hello_capture.py keeps the bytes, as for s2n-tls in row 4.4g.25):
 *
 * - wolfSSL's master (the commit tools/mlkem1024x448/build.sh names, built as that script builds it, X448 included),
 *   its client with no group and no key share set (tools/tls/wolfssl_keylog.c, GROUP "default"): wolfSSL/wolfssl#12420
 *   offers MLKEM1024X448 by default after SecP384r1MLKEM1024. The whole supported_groups list is pinned, as this build's
 *   configuration gives it (secp224r1 and ffdhe2048 are there because nothing configured them out), and the one key
 *   share, X25519MLKEM768's (checklist row 4.4g.47).
 * - BoringSSL's main (the commit src/lib/pki/mtcFromBoringssl.test.ts names), its bssl client with no option but
 *   -connect: from df4897da95 (2026-12-11) its signature_algorithms lists mldsa44, mldsa65 and mldsa87 first, ahead of
 *   the classical schemes (ssl/extensions.cc, kVerifySignatureAlgorithms; ab2ab9466a of 2026-12-10 took
 *   rsa_pkcs1_sha1 out of that list). The whole list is pinned, and its groups and key shares (row 4.4g.47).
 *
 * The control, in the CI step, swaps the two profiles' names, and both comparisons must then fail.
 *
 * Runs only with CLIENT_HELLO_JSONL set to the capture's output: one {"profile", "client_hello"} line per client.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { EXTENSION, extension, readClientHello, readClientKeyShare, SIGNATURE_SCHEME } from "./messages";

const PATH = process.env.CLIENT_HELLO_JSONL ?? "";

/** IANA's names for the NamedGroup values these ClientHellos carry (TLS Supported Groups registry). */
const GROUP_NAME: Record<number, string> = {
  0x0015: "secp224r1", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
  0x0100: "ffdhe2048", 0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024", 0x11ef: "MLKEM1024X448",
};
/** IANA's names for the SignatureScheme values (TLS SignatureScheme registry; ML-DSA's from draft-ietf-tls-mldsa). */
const SCHEME_NAME: Record<number, string> = {
  [SIGNATURE_SCHEME.mldsa44]: "mldsa44", [SIGNATURE_SCHEME.mldsa65]: "mldsa65", [SIGNATURE_SCHEME.mldsa87]: "mldsa87",
  0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512", 0x0301: "sha224_rsa",
  0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
  0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
  0x0809: "rsa_pss_pss_sha256", 0x080a: "rsa_pss_pss_sha384", 0x080b: "rsa_pss_pss_sha512",
};
const named = (table: Record<number, string>, code: number) => table[code] ?? `0x${code.toString(16).padStart(4, "0")}`;

/** A list of 2-byte values with a 2-byte length (supported_groups and signature_algorithms, RFC 9846 sections 4.3.7 and 4.3.3). */
function u16Vector(data: Uint8Array): number[] {
  const length = (data[0] << 8) | data[1];
  if (length + 2 !== data.length || length % 2 !== 0) throw new Error("not one even-length vector");
  const out: number[] = [];
  for (let i = 2; i < data.length; i += 2) out.push((data[i] << 8) | data[i + 1]);
  return out;
}

interface Expected {
  groups: string[];
  shares: [string, number][];
  schemes?: string[];
}

const EXPECTED: Record<string, Expected> = {
  "wolfssl-master-default": {
    groups: ["X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024X448", "SecP256r1MLKEM768", "secp521r1", "secp384r1", "x448",
      "secp256r1", "x25519", "secp224r1", "ffdhe2048"],
    shares: [["X25519MLKEM768", 1216]],
  },
  "boringssl-main-default": {
    groups: ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
    shares: [["X25519MLKEM768", 1216], ["x25519", 32]],
    schemes: ["mldsa44", "mldsa65", "mldsa87", "ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "rsa_pkcs1_sha256",
      "ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha384", "rsa_pkcs1_sha384", "rsa_pss_rsae_sha512", "rsa_pkcs1_sha512"],
  },
};

describe.skipIf(!PATH)("the default ClientHellos of wolfSSL's master and BoringSSL's main", () => {
  const hellos = PATH ? readFileSync(PATH, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { profile: string; client_hello: string }) : [];
  const read = (profile: string) => {
    const hello = hellos.find((h) => h.profile === profile);
    expect(hello, `no ClientHello for ${profile}`).toBeDefined();
    return readClientHello(Uint8Array.from(Buffer.from(hello!.client_hello, "hex")));
  };

  it("wolfssl-master-default: MLKEM1024X448 right after SecP384r1MLKEM1024, the whole list, and X25519MLKEM768's share", () => {
    const ch = read("wolfssl-master-default");
    const want = EXPECTED["wolfssl-master-default"];
    const groups = u16Vector(extension(ch.extensions, EXTENSION.supportedGroups)!).map((g) => named(GROUP_NAME, g));
    expect(groups.indexOf("MLKEM1024X448")).toBe(groups.indexOf("SecP384r1MLKEM1024") + 1);
    expect(groups).toEqual(want.groups);
    expect(readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!).map((e) => [named(GROUP_NAME, e.group), e.share.length]))
      .toEqual(want.shares);
  });

  it("boringssl-main-default: mldsa44, mldsa65 and mldsa87 first in signature_algorithms, the whole list, its groups and shares", () => {
    const ch = read("boringssl-main-default");
    const want = EXPECTED["boringssl-main-default"];
    const schemes = u16Vector(extension(ch.extensions, EXTENSION.signatureAlgorithms)!).map((s) => named(SCHEME_NAME, s));
    expect(schemes.slice(0, 3)).toEqual(["mldsa44", "mldsa65", "mldsa87"]);
    expect(schemes).toEqual(want.schemes);
    expect(u16Vector(extension(ch.extensions, EXTENSION.supportedGroups)!).map((g) => named(GROUP_NAME, g))).toEqual(want.groups);
    const shares = readClientKeyShare(extension(ch.extensions, EXTENSION.keyShare)!);
    expect(shares.map((e) => [named(GROUP_NAME, e.group), e.share.length])).toEqual(want.shares);
    // Its x25519 share is a key of its own, not the X25519 part of its X25519MLKEM768 share (RFC 9846 section 4.3.8).
    expect(Buffer.from(shares[1].share).equals(Buffer.from(shares[0].share.subarray(shares[0].share.length - 32)))).toBe(false);
  });
});
