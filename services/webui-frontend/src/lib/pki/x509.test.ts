/**
 * The self-signed ML-DSA certificates of RFC 9881 C.3 pass every check, and each
 * kind of tampering fails the check that should catch it, and only that check
 * where the others still hold.
 */
import { describe, expect, it } from "vitest";
import {
  bitString, boolean, concat, context, decode, fromBase64, integer, octetString, oid, readBitStringBytes, seq, set, time,
  tlv, utf8String,
} from "./der";
import { ML_DSA, readPrivateKeyInfo } from "./mldsaKeys";
import { OID } from "./oids";
import { basicConstraints, checkCertificate, keyUsage, nameText, readCertificate, type Certificate } from "./x509";
import { CERTIFICATES, PRIVATE_KEYS, PUBLIC_KEYS, type MlDsaSetName } from "./vectors/rfc9881AppendixC";

const SETS: MlDsaSetName[] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const AT = new Date(Date.UTC(2026, 10, 29));
const cert = (name: MlDsaSetName) => readCertificate(fromBase64(CERTIFICATES[name]));
function indexOfBytes(hay: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}
const failed = (c: Certificate, key: Uint8Array, at = AT) => checkCertificate(c, key, at).filter((x) => !x.ok).map((x) => x.name);

describe.each(SETS)("the %s certificate of RFC 9881 C.3", (name) => {
  const c = cert(name);

  it("is a v3, self-signed CA certificate of the C.2 key", () => {
    expect(c.version).toBe(3);
    expect(c.issuer.raw).toEqual(c.subject.raw);
    expect(nameText(c.subject)).toBe("O=IETF, CN=LAMPS WG");
    expect(ML_DSA[c.spkiOid].name).toBe(name);
    const spki = decode(fromBase64(PUBLIC_KEYS[name]));
    expect(c.publicKey).toEqual(readBitStringBytes(spki.children[1]));
    expect(basicConstraints(c)).toEqual({ cA: true });
    expect(keyUsage(c)).toEqual(["digitalSignature", "keyCertSign", "cRLSign"]);
  });

  it("passes every check with its own key", () => {
    expect(failed(c, c.publicKey)).toEqual([]);
  });

  it("does not verify when one byte of the TBSCertificate changes", () => {
    const raw = c.raw.slice();
    const at = indexOfBytes(raw, new TextEncoder().encode("LAMPS WG")) + 6; // the W, in the issuer (first)
    expect(raw[at]).toBe(0x57);
    raw[at] ^= 0x01;
    expect(failed(readCertificate(raw), c.publicKey)).toEqual(["signature verifies over the TBSCertificate"]);
  });

  it("does not verify when one byte of the signature changes", () => {
    const raw = c.raw.slice();
    raw[raw.length - 100] ^= 0x01;
    expect(failed(readCertificate(raw), c.publicKey)).toEqual(["signature verifies over the TBSCertificate"]);
  });

  it("does not verify with another key", () => {
    const other = SETS.find((s) => s !== name)!;
    expect(failed(c, cert(other).publicKey)).toEqual(["signature verifies over the TBSCertificate"]);
  });

  it("is not valid before its notBefore or after its notAfter", () => {
    expect(failed(c, c.publicKey, new Date(Date.UTC(2019, 0, 1)))).toEqual(["valid at the time asked"]);
    expect(failed(c, c.publicKey, new Date(Date.UTC(2041, 0, 1)))).toEqual(["valid at the time asked"]);
  });
});

describe("algorithm identifiers", () => {
  const c = cert("ML-DSA-44");

  it("an outer signatureAlgorithm unlike the inner one is refused", () => {
    // Re-encode with the outer identifier swapped for ML-DSA-65's: TBS and signature are untouched.
    const swapped = readCertificate(seq(c.tbs, seq(oid(ML_DSA["2.16.840.1.101.3.4.3.18"].oid)), bitString(c.signature)));
    expect(failed(swapped, c.publicKey)).toEqual([
      "signature algorithm is the same inside and outside",
      "signature has its parameter set's length",
      "signature verifies over the TBSCertificate",
    ]);
  });

  it("parameters in the signature algorithm are refused (RFC 9881 section 2)", () => {
    const withNull = readCertificate(seq(c.tbs, seq(oid(ML_DSA["2.16.840.1.101.3.4.3.17"].oid), tlv(0x05, new Uint8Array())),
      bitString(c.signature)));
    expect(failed(withNull, c.publicKey)).toEqual([
      "signature algorithm is the same inside and outside",
      "signature algorithm is ML-DSA, without parameters",
    ]);
  });
});

describe("a certificate built here", () => {
  // One key, the ML-DSA-44 key of C.1, signs a self-signed certificate made with der.ts.
  const key = readPrivateKeyInfo(fromBase64(PRIVATE_KEYS["ML-DSA-44"].seed));
  const { publicKey, secretKey } = key.set.impl.keygen(key.seed!);
  const name = seq(set(seq(oid(OID.commonName), utf8String("PKI lab test root"))));

  function build(usageBits: number[], keyUsageCritical = true) {
    const last = Math.max(...usageBits);
    const ku = new Uint8Array(1 + (last >> 3) + 1);
    ku[0] = 7 - (last & 7); // unused bits after the last named bit, as DER requires
    for (const b of usageBits) ku[1 + (b >> 3)] |= 0x80 >> (b & 7);
    const alg = seq(oid(key.set.oid));
    // A root: cA TRUE, as RFC 5280 section 4.2.1 (key usage) asks of a certificate asserting keyCertSign.
    const tbs = seq(context(0, integer(2)), integer(1), alg, name,
      seq(time(new Date(Date.UTC(2026, 0, 1))), time(new Date(Date.UTC(2030, 0, 1)))), name,
      seq(alg, bitString(publicKey)),
      context(3, seq(seq(oid(OID.basicConstraints), boolean(true), octetString(seq(boolean(true)))),
        seq(oid(OID.keyUsage), boolean(keyUsageCritical), octetString(tlv(0x03, ku))))));
    return readCertificate(seq(tbs, alg, bitString(key.set.impl.sign(tbs, secretKey))));
  }

  it("verifies, and reads back the usages it was given", () => {
    const c = build([0, 5, 6]);
    expect(keyUsage(c)).toEqual(["digitalSignature", "keyCertSign", "cRLSign"]);
    expect(failed(c, publicKey)).toEqual([]);
  });

  it("is refused when it gives an ML-DSA key a usage RFC 9881 section 5 does not allow", () => {
    const c = build([0, 2]); // keyEncipherment
    expect(keyUsage(c)).toEqual(["digitalSignature", "keyEncipherment"]);
    expect(failed(c, publicKey)).toEqual(["key usage allowed for an ML-DSA key"]);
  });

  it("keeps the exact bytes it signed", () => {
    const c = build([0]);
    expect(concat(c.tbs).length).toBe(c.tbs.length);
    expect(decode(c.raw).children[0].raw).toEqual(c.tbs);
  });
});
