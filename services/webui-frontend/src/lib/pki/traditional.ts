/**
 * The traditional halves of RFC 10073's composites as plain X.509 signature
 * algorithms, for one use: a composite signature cut to its traditional part and
 * presented as a plain RSA, ECDSA or EdDSA signature, which must not verify over
 * the TBSCertificate (RFC 10073 section 9.2.3: that part was made over M').
 *
 * The identifiers are RFC 4055's for RSASSA-PSS and for PKCS #1 v1.5 with SHA-2,
 * RFC 5758's for ECDSA with SHA-2, and RFC 8410's for Ed25519 and Ed448. An ECDSA
 * signature algorithm names no curve, the issuer's key does, so the curve comes
 * from the issuer's algorithm; a hash other than the one RFC 10073 pairs with that
 * curve is refused.
 */
import { type EcCurve, type Trad, type TradSignature } from "./composite";
import { context, expect, integer, oid, readInteger, readOid, seq, tlv, TAG, type DerNode } from "./der";
import { EC_OID, TRAD_OID } from "./oids";

type Hash = "SHA-256" | "SHA-384" | "SHA-512";

const HASH_OID: Record<Hash, string> = { "SHA-256": TRAD_OID.sha256, "SHA-384": TRAD_OID.sha384, "SHA-512": TRAD_OID.sha512 };
const ECDSA_OID: Record<Hash, string> = {
  "SHA-256": TRAD_OID.ecdsaWithSHA256, "SHA-384": TRAD_OID.ecdsaWithSHA384, "SHA-512": TRAD_OID.ecdsaWithSHA512,
};
const PKCS1_OID = { "SHA-256": TRAD_OID.sha256WithRSAEncryption, "SHA-384": TRAD_OID.sha384WithRSAEncryption } as const;

/** The hash RFC 10073 section 6 pairs with each curve; it is also each curve's own in @noble/curves. */
export const CURVE_HASH: Record<EcCurve, Hash> = {
  "P-256": "SHA-256", "P-384": "SHA-384", "P-521": "SHA-512", brainpoolP256r1: "SHA-256", brainpoolP384r1: "SHA-384",
};

const byValue = <T extends string>(m: Record<T, string>) =>
  Object.fromEntries(Object.entries(m).map(([k, v]) => [v, k])) as Record<string, T>;
const HASH_BY_OID = byValue(HASH_OID);
const ECDSA_BY_OID = byValue(ECDSA_OID);
const PKCS1_BY_OID = byValue(PKCS1_OID);

export function traditionalName(t: TradSignature & { bits?: number }): string {
  const rsa = "bits" in t && t.bits ? `RSA-${t.bits} ` : "";
  switch (t.kind) {
    case "rsa-pss": return `${rsa}RSASSA-PSS (${t.hash}, MGF1, salt ${t.saltLength})`;
    case "rsa-pkcs1": return `${rsa}RSASSA-PKCS1-v1_5 (${t.hash})`;
    case "ecdsa": return `ECDSA ${t.curve}`;
    case "ed25519": return "Ed25519";
    case "ed448": return "Ed448";
  }
}

/** The AlgorithmIdentifier of `t` as a plain X.509 signature algorithm. */
export function traditionalAlgorithmIdentifier(t: Trad): Uint8Array {
  switch (t.kind) {
    case "rsa-pss": {
      // RSASSA-PSS-params (RFC 4055 section 3.1, EXPLICIT tags); the trailer field keeps its default.
      const hash = seq(oid(HASH_OID[t.hash]));
      return seq(oid(TRAD_OID.rsassaPss),
        seq(context(0, hash), context(1, seq(oid(TRAD_OID.mgf1), hash)), context(2, integer(t.saltLength))));
    }
    case "rsa-pkcs1": return seq(oid(PKCS1_OID[t.hash]), tlv(TAG.NULL, new Uint8Array()));
    case "ecdsa": return seq(oid(ECDSA_OID[CURVE_HASH[t.curve]]));
    case "ed25519": return seq(oid(TRAD_OID.ed25519));
    case "ed448": return seq(oid(TRAD_OID.ed448));
  }
}

const SIGNATURE_OIDS = new Set([TRAD_OID.rsassaPss, ...Object.values(PKCS1_OID), ...Object.values(ECDSA_OID),
  TRAD_OID.ed25519, TRAD_OID.ed448]);

export function isTraditionalSignatureOid(o: string): boolean {
  return SIGNATURE_OIDS.has(o);
}

function hashOf(algId: DerNode, what: string): "SHA-256" | "SHA-384" {
  const h = HASH_BY_OID[readOid(expect(algId, TAG.SEQUENCE, what).children[0])];
  if (h !== "SHA-256" && h !== "SHA-384") throw new Error(`RSASSA-PSS: ${what} is not SHA-256 or SHA-384`);
  return h;
}

/** RSASSA-PSS-params with every field this page needs given, and the mask generation MGF1 over the same hash. */
function readPss(params: DerNode[]): TradSignature {
  if (params.length !== 1) throw new Error("RSASSA-PSS: the parameters are absent; RFC 4055 section 3.1 needs them here");
  const fields = expect(params[0], TAG.SEQUENCE, "RSASSA-PSS-params").children;
  const field = (n: number) => fields.find((f) => f.cls === 2 && f.number === n)?.children[0];
  const [h, mgf, salt, trailer] = [field(0), field(1), field(2), field(3)];
  if (!h || !mgf || !salt) throw new Error("RSASSA-PSS: a defaulted hash, mask generation or salt length (SHA-1) is not one RFC 10073 uses");
  const hash = hashOf(h, "hashAlgorithm");
  const m = expect(mgf, TAG.SEQUENCE, "maskGenAlgorithm").children;
  if (readOid(m[0]) !== TRAD_OID.mgf1 || !m[1] || hashOf(m[1], "MGF1's hash") !== hash) {
    throw new Error(`RSASSA-PSS: the mask generation is not MGF1 with ${hash}`);
  }
  if (trailer && readInteger(trailer) !== 1n) throw new Error("RSASSA-PSS: the trailer field is not 1 (RFC 4055 section 3.1)");
  return { kind: "rsa-pss", hash, saltLength: Number(readInteger(salt)) };
}

const CURVE_BY_OID = Object.fromEntries((Object.entries(EC_OID) as [string, string][])
  .filter(([k]) => k !== "ecPublicKey").map(([k, v]) => [v, k as EcCurve])) as Record<string, EcCurve>;

/**
 * An issuer's plain ECDSA key as the `issuer` an ECDSA signature by it takes its curve from: a SubjectPublicKeyInfo
 * algorithm of id-ecPublicKey with the namedCurve of one of the composites' curves (RFC 5480 section 2.1.1). Undefined
 * for any other key, an RSA, EdDSA, ML-DSA or composite one included, whose signatures name all they need themselves.
 */
export function ecdsaKey(spkiAlgorithm: DerNode): Trad | undefined {
  const [algorithm, parameters] = spkiAlgorithm.children;
  if (!algorithm || algorithm.tag !== TAG.OID || readOid(algorithm) !== EC_OID.ecPublicKey || parameters?.tag !== TAG.OID) return undefined;
  const curve = CURVE_BY_OID[readOid(parameters)];
  return curve ? { kind: "ecdsa", curve } : undefined;
}

/**
 * The plain signature algorithm `algId` names, its parameters held to their RFC,
 * with the curve of an ECDSA one taken from the issuer's algorithm `issuer`.
 */
export function readTraditionalAlgorithm(algId: DerNode, issuer?: Trad): TradSignature {
  const o = readOid(algId.children[0]);
  const params = algId.children.slice(1);
  const absent = (what: string) => {
    if (params.length) throw new Error(`${what}: the parameters MUST be absent`);
  };
  if (o === TRAD_OID.ed25519) {
    absent("Ed25519 (RFC 8410 section 3)");
    return { kind: "ed25519" };
  }
  if (o === TRAD_OID.ed448) {
    absent("Ed448 (RFC 8410 section 3)");
    return { kind: "ed448" };
  }
  if (ECDSA_BY_OID[o]) {
    absent("ECDSA (RFC 5758 section 3.2)");
    const hash = ECDSA_BY_OID[o];
    if (issuer?.kind !== "ecdsa") throw new Error(`ECDSA with ${hash} names no curve, and the issuer's key is not an ECDSA one`);
    if (CURVE_HASH[issuer.curve] !== hash) {
      throw new Error(`ECDSA with ${hash} over ${issuer.curve}, which RFC 10073 pairs with ${CURVE_HASH[issuer.curve]}`);
    }
    return { kind: "ecdsa", curve: issuer.curve };
  }
  if (PKCS1_BY_OID[o]) {
    if (params.length !== 1 || params[0].tag !== TAG.NULL) throw new Error("RSASSA-PKCS1-v1_5: the parameters MUST be NULL (RFC 4055 section 5)");
    return { kind: "rsa-pkcs1", hash: PKCS1_BY_OID[o] };
  }
  if (o === TRAD_OID.rsassaPss) return readPss(params);
  throw new Error(`${o} is not a signature algorithm this page checks`);
}
