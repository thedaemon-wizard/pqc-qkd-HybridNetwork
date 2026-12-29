/**
 * CycloneDX 1.7 CBOMs of what /pki, /tls, /ca, /pgp and /dnssec make in this tab: the algorithms, the
 * certificates and their public keys, for /tls the TLS 1.3 handshake as a protocol,
 * for /ca the hierarchy's four certificates with the CMP and ACME exchanges it
 * finished as protocols, the token section's hierarchy and the Merkle tree certificate
 * section's two certificates, for /pgp the four OpenPGP keys and the message and
 * detached signature as one protocol, and for /dnssec the zone's two keys and the signed zone
 * and its validation as one protocol (with SHA-1 where the zone denies existence with NSEC3,
 * as the hash of its hashed owner names), each a component of type "cryptographic-asset" with its
 * cryptoProperties; and the libraries that implement each algorithm here, as the
 * `provides` of their dependency entries.
 *
 * Only what the page made is in it. No private key, seed, shared secret or traffic
 * secret: the one related-crypto-material type it uses is "public-key", it writes no
 * `value`, and a public key appears as its identifier and SHA-256 fingerprint. It
 * names no date by which an algorithm is to be replaced.
 *
 * Names follow the CycloneDX Cryptography Registry of the 1.7 specification
 * (cryptography-defs.json), whose page says to "use the pattern to construct the
 * component name": ML-DSA-65, RSA-PSS-SHA-256-MGF1-32-2048, ECDSA-P-256-SHA-256,
 * HKDF-SHA-256, AES-256-OCB. The registry has no family for RFC 10073's composites, for RFC
 * 10024's X25519MLKEM768 or for RFC 9980's OpenPGP composites: each is primitive "combiner", as
 * the specification's own example of a TLS hybrid design is, keeps the name its RFC gives it,
 * and depends on the algorithms it combines.
 *
 * nistQuantumSecurityLevel is the category FIPS 204 (section 4) or FIPS 203 (section
 * 8) gives the parameter set, and 0, which CycloneDX defines as "none of the
 * categories are met", for RSA, ECDSA, EdDSA and X25519. The hashes, the MAC, the
 * KDF, AES and the combiners carry none.
 *
 * A certificate carries no fingerprint. CycloneDX 1.7 defines it as a hash "of the
 * certificate excluding it's signature", which is not what `openssl x509 -fingerprint`
 * or any other common tool computes (they hash the whole DER); that wording stays in
 * 1.x, a change to it being a breaking one, and which bytes the field covers is open
 * for CycloneDX 2.0 (CycloneDX/specification#1081, after #1031). Until it is settled
 * a value either way would be read wrongly by someone, so a certificate is identified
 * by its issuer and serial number (the pair RFC 5280's serialNumber field makes unique), and its public key by
 * the SHA-256 fingerprint of its SubjectPublicKeyInfo.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { authorityKeyId, subjectKeyId, type Chain, type LabAlg } from "../pki/build";
import { type CompositeAlg, type EcCurve, type Trad } from "../pki/composite";
import { bitString, decode as decodeDer, equalBytes, hex, readOid, seq } from "../pki/der";
import { type MlDsaSet } from "../pki/mldsaKeys";
import { ID_EDWARDS, ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH, OID, TRAD_OID } from "../pki/oids";
import { CURVE_HASH } from "../pki/traditional";
import { basicConstraints, commonName, keyUsage, readCertificate, rfc4514Name, type Certificate } from "../pki/x509";
import type { HandshakeResult } from "../tls/handshake";
import type { AcmeRun } from "../pki/acme";
import { OCSP_OID } from "../pki/ocsp";
import type { OcspRun } from "../pki/ocspScenario";
import { REASON } from "../pki/crl";
import { certHashFor, type CmpRun } from "../pki/cmp";
import type { CmpMacRun, MacHashName } from "../pki/cmpMac";
import { MANDATORY_WRAP } from "../pki/cms";
import { DNSSEC_MLDSA_DRAFT, MTC_DRAFT } from "../pki/drafts";
import { ID_ALG_MTC_PROOF, readMtcCaCertificate } from "../pki/mtcCert";
import type { Hierarchy } from "../pki/hierarchy";
import { ES256, type AccountAlg } from "../pki/jose";
import { ML_DSA, mlDsaSet } from "../pki/mldsaKeys";
import type { MlKemSetName } from "../pki/mlkemKeys";
import { CMS_OID, MAC_OID } from "../pki/oids";
import type { PgpRun } from "../pgp/lab";
import type { AlgorithmNumber as DnssecAlgorithmNumber } from "../dnssec/algorithms";
import type { DnssecRun } from "../dnssec/lab";
import { dsDigest, rdataWire, type DnskeyRdata } from "../dnssec/wire";

/** A DNSKEY's SHA-256 DS digest (RFC 4509), its fingerprint in a CBOM. */
const dsDigestOf = (owner: string, key: DnskeyRdata) => dsDigest(owner, rdataWire(key));

export const SPEC_VERSION = "1.7";
export const SCHEMA = "http://cyclonedx.org/schema/bom-1.7.schema.json";
/** The media type CycloneDX registered for its JSON format. */
export const MEDIA_TYPE = "application/vnd.cyclonedx+json";

type Primitive = "signature" | "hash" | "xof" | "kdf" | "mac" | "kem" | "key-agree" | "ae" | "combiner" | "key-wrap" | "block-cipher";
/** CycloneDX's cryptoFunctions, in the order its schema lists them. */
const FUNCTIONS = ["generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify",
  "encapsulate", "decapsulate"] as const;
type Fn = (typeof FUNCTIONS)[number];

/** Who performs an algorithm in this tab. */
type Provider = "@noble/post-quantum" | "@noble/curves" | "@noble/hashes" | "@noble/ciphers" | "web-crypto" | "page";

interface Alg {
  name: string;
  primitive: Primitive;
  family?: string;
  parameterSetIdentifier?: string;
  ellipticCurve?: string;
  /** "other" for OCB, which CycloneDX 1.7's list of modes does not name. */
  mode?: "gcm" | "cbc" | "other";
  padding?: "pkcs1v15" | "pkcs7";
  oid?: string;
  nistQuantumSecurityLevel?: number;
  description?: string;
  /** What it is made of, each with the functions it performs for this one. */
  parts?: { alg: Alg; fns: (own: Fn[]) => Fn[] }[];
  by: Provider[];
}

export interface CdxHash { alg: "SHA-256"; content: string }
export interface CdxRelated { type: string; ref: string }

export interface CdxComponent {
  type: "cryptographic-asset" | "library" | "platform" | "application";
  "bom-ref": string;
  name: string;
  group?: string;
  version?: string;
  description?: string;
  purl?: string;
  licenses?: { license: { id: string } }[];
  /**
   * CycloneDX 1.7's identity evidence: how the component was found. Set only on an algorithm the lab performed in
   * this tab, which the writer saw because the lab's own code called it ("instrumentation"). It says how the
   * algorithm was identified, not how strongly it is used; an algorithm only named has none.
   */
  evidence?: { identity: { field: "name"; confidence: 1; concludedValue: string;
    methods: { technique: "instrumentation"; confidence: 1; value: string }[]; tools: string[] }[] };
  cryptoProperties?: {
    assetType: "algorithm" | "certificate" | "protocol" | "related-crypto-material";
    algorithmProperties?: {
      primitive: Primitive;
      algorithmFamily?: string;
      parameterSetIdentifier?: string;
      ellipticCurve?: string;
      mode?: string;
      padding?: string;
      executionEnvironment?: "software-plain-ram";
      cryptoFunctions?: Fn[];
      nistQuantumSecurityLevel?: number;
    };
    certificateProperties?: {
      serialNumber: string;
      subjectName: string;
      issuerName: string;
      notValidBefore: string;
      notValidAfter: string;
      certificateFormat: "X.509";
      certificateFileExtension: "pem";
      /** CycloneDX 1.7's common extensions (a name of its list and a value) or custom ones (a name, and a value if any). */
      certificateExtensions: { commonExtensionName?: string; commonExtensionValue?: string; customExtensionName?: string; customExtensionValue?: string }[];
      relatedCryptographicAssets: CdxRelated[];
      /** CycloneDX 1.7's lifecycle state, here only "revoked", with the reason. */
      certificateState?: { state: "revoked"; reason: string }[];
    };
    relatedCryptoMaterialProperties?: {
      type: "public-key";
      id: string;
      fingerprint: CdxHash;
      relatedCryptographicAssets: CdxRelated[];
    };
    protocolProperties?: {
      /** "tls" for /tls; "other" for CMP, ACME and OpenPGP, which CycloneDX 1.7's list of protocols does not name. */
      type: "tls" | "other";
      version?: string;
      cipherSuites?: { name: string; algorithms: string[]; identifiers: string[]; tlsGroups: string[]; tlsSignatureSchemes: string[] }[];
      relatedCryptographicAssets: CdxRelated[];
    };
    oid?: string;
  };
}

export interface CdxDependency { ref: string; dependsOn?: string[]; provides?: string[] }

export interface Cbom {
  $schema: typeof SCHEMA;
  bomFormat: "CycloneDX";
  specVersion: typeof SPEC_VERSION;
  serialNumber: string;
  version: 1;
  metadata: {
    timestamp: string;
    tools: { components: CdxComponent[] };
    component: CdxComponent;
  };
  components: CdxComponent[];
  dependencies: CdxDependency[];
  compositions: { aggregate: "incomplete"; dependencies: string[] }[];
}

// -- The algorithms ---------------------------------------------------------------

/** A hash inside a signature algorithm is used when the signature is made or checked, not when its key is. */
const digest = (own: Fn[]): Fn[] => (own.some((f) => f === "sign" || f === "verify" || f === "tag" || f === "digest") ? ["digest"] : []);
const same = (own: Fn[]) => own;

const SHA2: Record<"SHA-256" | "SHA-384" | "SHA-512", Alg> = {
  "SHA-256": { name: "SHA-256", primitive: "hash", family: "SHA-2", parameterSetIdentifier: "256", oid: TRAD_OID.sha256, by: ["@noble/hashes"] },
  "SHA-384": { name: "SHA-384", primitive: "hash", family: "SHA-2", parameterSetIdentifier: "384", oid: TRAD_OID.sha384, by: ["@noble/hashes"] },
  "SHA-512": { name: "SHA-512", primitive: "hash", family: "SHA-2", parameterSetIdentifier: "512", oid: TRAD_OID.sha512, by: ["@noble/hashes"] },
};
/** id-shake256 (2.16.840.1.101.3.4.2.12), under the hashAlgs arc of oids.ts. */
const SHAKE256: Alg = { name: "SHAKE256", primitive: "xof", family: "SHA-3", parameterSetIdentifier: "256",
  oid: "2.16.840.1.101.3.4.2.12", by: ["@noble/hashes"] };

const PRE_HASH: Record<CompositeAlg["ph"], Alg> = { SHA256: SHA2["SHA-256"], SHA512: SHA2["SHA-512"], "SHAKE256/64": SHAKE256 };

/** FIPS 204 section 4: ML-DSA-44, -65 and -87 are security categories 2, 3 and 5. */
const ML_DSA_CATEGORY: Record<MlDsaSet["name"], number> = { "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5 };

function mlDsa(set: MlDsaSet): Alg {
  return { name: set.name, primitive: "signature", family: "ML-DSA", parameterSetIdentifier: set.name.slice(-2), oid: set.oid,
    nistQuantumSecurityLevel: ML_DSA_CATEGORY[set.name], description: "FIPS 204", by: ["@noble/post-quantum"] };
}

/** The registry's name of each curve (its "nist", "brainpool" and "other" lists) and its entry in ellipticCurvesEnum. */
const CURVE: Record<EcCurve, { name: string; enum: string }> = {
  "P-256": { name: "P-256", enum: "nist/P-256" },
  "P-384": { name: "P-384", enum: "nist/P-384" },
  "P-521": { name: "P-521", enum: "nist/P-521" },
  brainpoolP256r1: { name: "brainpoolP256r1", enum: "brainpool/brainpoolP256r1" },
  brainpoolP384r1: { name: "brainpoolP384r1", enum: "brainpool/brainpoolP384r1" },
};
const ECDSA_OID = { "SHA-256": TRAD_OID.ecdsaWithSHA256, "SHA-384": TRAD_OID.ecdsaWithSHA384, "SHA-512": TRAD_OID.ecdsaWithSHA512 } as const;
const PKCS1_OID = { "SHA-256": TRAD_OID.sha256WithRSAEncryption, "SHA-384": TRAD_OID.sha384WithRSAEncryption } as const;

/** A composite's traditional half (RFC 10073 section 6), named by the registry's pattern for its family. */
function traditional(t: Trad): Alg {
  const rsa = "the page's own RFC 8017 code verifies it; the browser's Web Crypto API makes the key and signs";
  switch (t.kind) {
    case "rsa-pss":
      return { name: `RSA-PSS-${t.hash}-MGF1-${t.saltLength}-${t.bits}`, primitive: "signature", family: "RSASSA-PSS",
        parameterSetIdentifier: `${t.bits}`, oid: TRAD_OID.rsassaPss, nistQuantumSecurityLevel: 0,
        description: `RSASSA-PSS with ${t.hash}, MGF1 with ${t.hash} and a ${t.saltLength}-byte salt, a ${t.bits}-bit modulus; ${rsa}`,
        parts: [{ alg: SHA2[t.hash], fns: digest }], by: ["web-crypto", "page"] };
    case "rsa-pkcs1":
      return { name: `RSA-PKCS1-1.5-${t.hash}-${t.bits}`, primitive: "signature", family: "RSASSA-PKCS1",
        parameterSetIdentifier: `${t.bits}`, padding: "pkcs1v15", oid: PKCS1_OID[t.hash], nistQuantumSecurityLevel: 0,
        description: `RSASSA-PKCS1-v1_5 with ${t.hash}, a ${t.bits}-bit modulus; ${rsa}`,
        parts: [{ alg: SHA2[t.hash], fns: digest }], by: ["web-crypto", "page"] };
    case "ecdsa": {
      const h = CURVE_HASH[t.curve];
      return { name: `ECDSA-${CURVE[t.curve].name}-${h}`, primitive: "signature", family: "ECDSA",
        ellipticCurve: CURVE[t.curve].enum, oid: ECDSA_OID[h], nistQuantumSecurityLevel: 0,
        parts: [{ alg: SHA2[h], fns: digest }], by: ["@noble/curves"] };
    }
    case "ed25519":
      return { name: "Ed25519", primitive: "signature", family: "EdDSA", ellipticCurve: "other/Ed25519", oid: TRAD_OID.ed25519,
        nistQuantumSecurityLevel: 0, by: ["@noble/curves"] };
    case "ed448":
      return { name: "Ed448", primitive: "signature", family: "EdDSA", ellipticCurve: "other/Ed448", oid: TRAD_OID.ed448,
        nistQuantumSecurityLevel: 0, by: ["@noble/curves"] };
  }
}

function composite(c: CompositeAlg): Alg {
  const t = traditional(c.trad);
  const ph = c.ph === "SHAKE256/64" ? "a 64-byte SHAKE256" : `a ${PRE_HASH[c.ph].name}`;
  return { name: c.name, primitive: "combiner", oid: c.oid,
    description: `RFC 10073: ${c.mldsa.name} and ${t.name}, each over the message representative M', `
      + `which carries ${ph} pre-hash of the message; both must verify`,
    parts: [{ alg: mlDsa(c.mldsa), fns: same }, { alg: t, fns: same }, { alg: PRE_HASH[c.ph], fns: digest }], by: ["page"] };
}

function labAlgorithm(a: LabAlg): Alg {
  return a.kind === "ml-dsa" ? mlDsa(a.set) : composite(a.composite);
}

/** id-alg-ml-kem-768 (FIPS 203; RFC 9935 section 3). FIPS 203 section 8: security category 3. */
const ML_KEM_768: Alg = { name: "ML-KEM-768", primitive: "kem", family: "ML-KEM", parameterSetIdentifier: "768",
  oid: "2.16.840.1.101.3.4.4.2", nistQuantumSecurityLevel: 3, description: "FIPS 203", by: ["@noble/post-quantum"] };
/** id-X25519 ::= { 1 3 101 110 } (RFC 8410 section 3); the registry's ECDH variant "x25519|x448", its curve Curve25519. */
const X25519: Alg = { name: "x25519", primitive: "key-agree", family: "ECDH", ellipticCurve: "other/Curve25519",
  oid: `${ID_EDWARDS}.110`, nistQuantumSecurityLevel: 0, description: "RFC 7748, with the all-zero check of RFC 9846 section 7.4.2",
  by: ["@noble/curves"] };
const X25519MLKEM768: Alg = { name: "X25519MLKEM768", primitive: "combiner",
  description: "RFC 10024 section 4: the ML-KEM-768 encapsulation key and an X25519 share from the client, the ciphertext and "
    + "an X25519 share from the server, and the 64-byte shared secret ML-KEM's then X25519's",
  parts: [{ alg: ML_KEM_768, fns: same }, { alg: X25519, fns: () => ["keygen", "keyderive"] }], by: ["page"] };
/** id-alg-ml-kem-1024 (FIPS 203; RFC 9935 section 3). FIPS 203 section 8: security category 5. */
const ML_KEM_1024: Alg = { name: "ML-KEM-1024", primitive: "kem", family: "ML-KEM", parameterSetIdentifier: "1024",
  oid: "2.16.840.1.101.3.4.4.3", nistQuantumSecurityLevel: 5, description: "FIPS 203", by: ["@noble/post-quantum"] };
/** id-alg-ml-kem-512 (FIPS 203; RFC 9935 section 3). FIPS 203 section 8: security category 1. */
const ML_KEM_512: Alg = { name: "ML-KEM-512", primitive: "kem", family: "ML-KEM", parameterSetIdentifier: "512",
  oid: "2.16.840.1.101.3.4.4.1", nistQuantumSecurityLevel: 1, description: "FIPS 203", by: ["@noble/post-quantum"] };
const ML_KEM: Record<MlKemSetName, Alg> = { "ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024 };
/** id-X448 ::= { 1 3 101 111 } (RFC 8410 section 3); the registry's ECDH variant "x25519|x448", its curve Curve448. */
const X448: Alg = { name: "x448", primitive: "key-agree", family: "ECDH", ellipticCurve: "other/Curve448",
  oid: `${ID_EDWARDS}.111`, nistQuantumSecurityLevel: 0, description: "RFC 7748, with the all-zero check of RFC 9846 section 7.4.2",
  by: ["@noble/curves"] };
/** An Internet-Draft's group, not RFC 10024's; the /tls page does not offer it, so no CBOM of the page names it. */
const MLKEM1024X448: Alg = { name: "MLKEM1024X448", primitive: "combiner",
  description: "draft-preussmattsson-tls-mlkem1024-x448 section 3: the ML-KEM-1024 encapsulation key and an X448 share from the "
    + "client, the ciphertext and an X448 share from the server, and the 88-byte shared secret ML-KEM's then X448's",
  parts: [{ alg: ML_KEM_1024, fns: same }, { alg: X448, fns: () => ["keygen", "keyderive"] }], by: ["page"] };
/** id-ecDH (RFC 5480 section 2.1.2) on a NIST curve, ephemeral in TLS 1.3; the registry's ECDH variant "ECDH[E][-{ellipticCurve}]". */
const ecdhe = (c: "P-256" | "P-384"): Alg => ({ name: `ECDHE-${c}`, primitive: "key-agree", family: "ECDH", ellipticCurve: CURVE[c].enum,
  oid: "1.3.132.1.12", nistQuantumSecurityLevel: 0,
  description: "RFC 9846 section 4.3.8 (ECDHE parameters: a share in uncompressed form, checked to be on the curve) and section "
    + "7.4.2 (the shared secret is the x-coordinate)", by: ["@noble/curves"] });
const ECDHE_P256 = ecdhe("P-256");
const ECDHE_P384 = ecdhe("P-384");
const SECP256R1MLKEM768: Alg = { name: "SecP256r1MLKEM768", primitive: "combiner",
  description: "RFC 10024 section 4: a P-256 share and the ML-KEM-768 encapsulation key from the client, a P-256 share and the "
    + "ciphertext from the server, and the 64-byte shared secret, the ECDH one's then ML-KEM's",
  parts: [{ alg: ECDHE_P256, fns: () => ["keygen", "keyderive"] }, { alg: ML_KEM_768, fns: same }], by: ["page"] };
const SECP384R1MLKEM1024: Alg = { name: "SecP384r1MLKEM1024", primitive: "combiner",
  description: "RFC 10024 section 4: a P-384 share and the ML-KEM-1024 encapsulation key from the client, a P-384 share and the "
    + "ciphertext from the server, and the 80-byte shared secret, the ECDH one's 48 bytes then ML-KEM's 32",
  parts: [{ alg: ECDHE_P384, fns: () => ["keygen", "keyderive"] }, { alg: ML_KEM_1024, fns: same }], by: ["page"] };
/** id-hmacWithSHA256 (RFC 8018 Appendix B.1.2). */
const HMAC_SHA256: Alg = { name: "HMAC-SHA-256", primitive: "mac", family: "HMAC", oid: "1.2.840.113549.2.9",
  parts: [{ alg: SHA2["SHA-256"], fns: digest }], by: ["@noble/hashes"] };
/** HMAC with SHA-256, SHA-384 or SHA-512 (RFC 8018 Appendix B.1.2; RFC 9481 section 6.2.1). */
const hmacOf = (hash: MacHashName): Alg => (hash === "SHA-256" ? HMAC_SHA256 : { name: `HMAC-${hash}`, primitive: "mac", family: "HMAC",
  oid: hash === "SHA-384" ? MAC_OID.hmacWithSha384 : MAC_OID.hmacWithSha512, parts: [{ alg: SHA2[hash], fns: digest }], by: ["@noble/hashes"] });
/** What a CMP exchange protected with PBMAC1 chose: the hash of the PRF and the MAC, the count, and the key's length in octets. */
interface Pbmac1Named { hash: MacHashName; iterations: number; keyLength: number }
/** id-PBKDF2 (RFC 8018 section 5.2 and Appendix A.2), by the registry's "PBKDF2[-{hashAlgorithm}][-{iterations}][-{dkLen}]". */
const pbkdf2Of = (c: Pbmac1Named): Alg => ({ name: `PBKDF2-${c.hash}-${c.iterations}-${c.keyLength}`, primitive: "kdf", family: "PBKDF2",
  oid: MAC_OID.pbkdf2, description: `RFC 8018 section 5.2: the MAC key from the shared secret and the message's salt, HMAC-${c.hash} as its `
    + `PRF, ${c.iterations} iterations, ${c.keyLength} octets`, parts: [{ alg: hmacOf(c.hash), fns: () => ["tag"] }], by: ["@noble/hashes"] });
/**
 * id-PBMAC1 (RFC 8018 section 7.1 and Appendix A.5; RFC 9481 section 6.1.2), by the registry's
 * "PBMAC1[-{macAlgorithm}][-{hashAlgorithm}][-{iterations}][-{dkLen}]": the MAC, then the PRF's hash, the count and the key length.
 */
const pbmac1Of = (c: Pbmac1Named): Alg => ({ name: `PBMAC1-HMAC-${c.hash}-${c.hash}-${c.iterations}-${c.keyLength}`, primitive: "mac",
  family: "PBMAC1", oid: MAC_OID.pbmac1, description: "RFC 8018 section 7.1, the password-based MAC RFC 9481 section 6.1.2 gives CMP: a key "
    + "derived with PBKDF2 from the secret the end entity and the CA share, then HMAC over the DER of the message's header and body. "
    + "The secret on this page is a published lab value",
  parts: [{ alg: pbkdf2Of(c), fns: () => ["keyderive"] }, { alg: hmacOf(c.hash), fns: () => ["tag"] }], by: ["page"] });

/** id-alg-hkdf-with-sha256 (RFC 8619 section 2). */
const HKDF_SHA256: Alg = { name: "HKDF-SHA-256", primitive: "kdf", family: "HKDF", oid: "1.2.840.113549.1.9.16.3.28",
  description: "RFC 5869, as RFC 9846 section 7.1 uses it", parts: [{ alg: HMAC_SHA256, fns: () => ["tag"] }], by: ["@noble/hashes"] };
/** id-aes128-GCM (RFC 5084 section 3.2). */
const AES_128_GCM: Alg = { name: "AES-128-GCM", primitive: "ae", family: "AES", parameterSetIdentifier: "128", mode: "gcm",
  oid: "2.16.840.1.101.3.4.1.6",
  description: "The cipher suite's record protection, RFC 9846 section 5.2: it seals and opens the handshake messages after "
    + "ServerHello and one line of application data each way, in this tab", by: ["@noble/ciphers"] };

/** HKDF with SHA-256 as a KEMRecipientInfo uses it (RFC 9629 section 5): the empty salt of RFC 9936 section 2.2.1. */
const HKDF_SHA256_CMS: Alg = { ...HKDF_SHA256, description: "RFC 5869 with an empty salt, as RFC 9629 section 5 and RFC 9936 section 2.2.1 use it: "
  + "the key-encryption key from the ML-KEM shared secret" };
/** id-aes128-wrap and id-aes256-wrap (RFC 3565 section 2.3.2); the registry's key-wrap variant "AES[-(128|192|256)][-(KW|KWP)]". */
const aesKw = (bits: 128 | 256): Alg => ({ name: `AES-${bits}-KW`, primitive: "key-wrap", family: "AES", parameterSetIdentifier: `${bits}`,
  oid: bits === 128 ? CMS_OID.aes128Wrap : CMS_OID.aes256Wrap,
  description: "RFC 3394 key wrap of the content-encryption key, the size RFC 9936 section 2.1 makes mandatory with the ML-KEM set",
  by: ["@noble/ciphers"] });
/** id-aes128-CBC and id-aes256-CBC (RFC 3565 section 4.1), padded as RFC 5652 section 6.3 asks. */
const aesCbc = (bits: 128 | 256): Alg => ({ name: `AES-${bits}-CBC`, primitive: "block-cipher", family: "AES", parameterSetIdentifier: `${bits}`,
  mode: "cbc", padding: "pkcs7", oid: bits === 128 ? CMS_OID.aes128Cbc : CMS_OID.aes256Cbc,
  description: "The EnvelopedData's content encryption: the certificate the CA returns in its cp, the key the same size as the wrap's (RFC 9481)",
  by: ["@noble/ciphers"] });
/** The hash in certConf, by certHashFor's name (RFC 9810 section 5.3.18). */
const CERT_HASH_ALG: Record<string, Alg> = { "SHA-256": SHA2["SHA-256"], "SHA-384": SHA2["SHA-384"], "SHA-512": SHA2["SHA-512"],
  "SHAKE256/64": SHAKE256 };

/**
 * id-alg-mtcProof (MTC_DRAFT section 6.2, lib/pki/drafts.ts): a Merkle Tree certificate's "signature" is an
 * inclusion proof in its CA's tree (SHA-256, as RFC 9162 hashes one) with the cosignatures of the subtree the relying
 * party asks for, in the cosigners' ML-DSA set, which the section lets the reader choose and the CA certificate names
 * (section 5.5). The registry has no family for it: a combiner, as RFC 10073's composites are.
 */
const mtcProof = (cosigners: MlDsaSet): Alg => ({ name: "id-alg-mtcProof", primitive: "combiner", oid: ID_ALG_MTC_PROOF,
  description: `${MTC_DRAFT}: an inclusion proof in the CA's Merkle tree (SHA-256) and the `
    + `cosignatures of a subtree containing it, each ${cosigners.name}; the page's model of a Merkle Tree CA makes and checks it`,
  parts: [{ alg: SHA2["SHA-256"], fns: () => ["digest"] }, { alg: mlDsa(cosigners), fns: same }], by: ["page"] });

/** The IANA names (TLS SignatureScheme registry, draft-ietf-tls-mldsa) of the ML-DSA schemes. */
const SCHEME: Record<MlDsaSet["name"], string> = { "ML-DSA-44": "mldsa44", "ML-DSA-65": "mldsa65", "ML-DSA-87": "mldsa87" };

// -- Building one ------------------------------------------------------------------

const LIBRARY_OF: Record<Exclude<Provider, "web-crypto" | "page">, string> = {
  "@noble/post-quantum": "ML-DSA and ML-KEM", "@noble/curves": "ECDSA, EdDSA and X25519", "@noble/hashes": "SHA-2, SHA-3, HMAC, HKDF and PBKDF2",
  "@noble/ciphers": "AES: key wrap, CBC, and the block cipher under this page's OCB",
};
const WEB_CRYPTO_REF = "platform/web-crypto";

const purl = (pkg: string, version: string) => `pkg:npm/${pkg.replace("@", "%40")}@${version}`;
/** A date as CycloneDX's date-time, to the second, as X.509 keeps it. */
export const dateTime = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
const colonHex = (b: Uint8Array) => hex(b).toUpperCase().match(/../g)!.join(":");

class Inventory {
  readonly components: CdxComponent[] = [];
  private readonly algorithms = new Map<string, { component: CdxComponent; alg: Alg; fns: Set<Fn> }>();
  private readonly dependsOn = new Map<string, string[]>();
  private readonly provided = new Map<Provider, string[]>();

  /** The reference of `a`, added once with what it is made of; `fns` add to what it does. */
  algorithm(a: Alg, fns: Fn[]): string {
    const ref = `algorithm/${a.name}`;
    let entry = this.algorithms.get(ref);
    if (!entry) {
      const component: CdxComponent = { type: "cryptographic-asset", "bom-ref": ref, name: a.name,
        ...(a.description ? { description: a.description } : {}),
        cryptoProperties: { assetType: "algorithm", algorithmProperties: { primitive: a.primitive,
          ...(a.family ? { algorithmFamily: a.family } : {}),
          ...(a.parameterSetIdentifier ? { parameterSetIdentifier: a.parameterSetIdentifier } : {}),
          ...(a.ellipticCurve ? { ellipticCurve: a.ellipticCurve } : {}),
          ...(a.mode ? { mode: a.mode } : {}),
          ...(a.padding ? { padding: a.padding } : {}),
          ...(a.nistQuantumSecurityLevel !== undefined ? { nistQuantumSecurityLevel: a.nistQuantumSecurityLevel } : {}),
        }, ...(a.oid ? { oid: a.oid } : {}) } };
      entry = { component, alg: a, fns: new Set() };
      this.algorithms.set(ref, entry);
      this.components.push(component);
      this.dependsOn.set(ref, []);
      for (const p of a.by) this.provided.set(p, [...(this.provided.get(p) ?? []), ref]);
    }
    for (const f of fns) entry.fns.add(f);
    const parts = (a.parts ?? []).map((p) => this.algorithm(p.alg, p.fns(fns)));
    this.dependsOn.set(ref, [...new Set([...this.dependsOn.get(ref)!, ...parts])]);
    return ref;
  }

  /** A certificate, its signature algorithm (the issuer's) and its subject's public key. */
  certificate(which: string, cert: Certificate, signedWith: string | undefined, publicKey: string, issuer?: string,
    revoked?: string): string {
    const ref = `certificate/${which}`;
    const ku = keyUsage(cert) ?? [];
    const words: Record<string, string> = { digitalSignature: "Digital Signature", keyCertSign: "Certificate Sign", cRLSign: "CRL Sign",
      keyEncipherment: "Key Encipherment" };
    const critical = (oid: string) => (cert.extensions.find((e) => e.oid === oid)?.critical ? "critical, " : "");
    const bc = basicConstraints(cert);
    const ski = subjectKeyId(cert);
    const aki = authorityKeyId(cert);
    const extensions = [
      ...(bc ? [{ commonExtensionName: "basicConstraints", commonExtensionValue: `${critical(OID.basicConstraints)}CA:${bc.cA ? "TRUE" : "FALSE"}` }] : []),
      ...(ku.length ? [{ commonExtensionName: "keyUsage",
        commonExtensionValue: `${critical(OID.keyUsage)}${ku.map((u) => words[u] ?? u).join(", ")}` }] : []),
      ...(ski ? [{ commonExtensionName: "subjectKeyIdentifier", commonExtensionValue: colonHex(ski) }] : []),
      ...(aki ? [{ commonExtensionName: "authorityKeyIdentifier", commonExtensionValue: `keyid:${colonHex(aki)}` }] : []),
      ...extendedKeyUsageOf(cert),
      // id-pkix-ocsp-nocheck (RFC 6960, Authorized Responders), which CycloneDX 1.7 names no common extension for.
      ...(cert.extensions.some((e) => e.oid === OCSP_OID.nocheck) ? [{ customExtensionName: "id-pkix-ocsp-nocheck", customExtensionValue: "NULL" }] : []),
    ];
    this.components.push({ type: "cryptographic-asset", "bom-ref": ref, name: commonName(cert.subject) ?? which,
      cryptoProperties: { assetType: "certificate", certificateProperties: {
        serialNumber: cert.serial.toString(16).toUpperCase(),
        subjectName: rfc4514Name(cert.subject),
        issuerName: rfc4514Name(cert.issuer),
        notValidBefore: dateTime(cert.notBefore),
        notValidAfter: dateTime(cert.notAfter),
        certificateFormat: "X.509",
        certificateFileExtension: "pem",
        certificateExtensions: extensions,
        // An unsigned certificate (RFC 9925) names no signature algorithm, there being no signature.
        relatedCryptographicAssets: [...(signedWith ? [{ type: "algorithm", ref: signedWith }] : []), { type: "publicKey", ref: publicKey }],
        ...(revoked ? { certificateState: [{ state: "revoked" as const, reason: revoked }] } : {}),
      } } });
    // A certificate rests on its issuer's.
    this.dependsOn.set(ref, issuer ? [issuer] : []);
    return ref;
  }

  publicKey(which: string, cert: Certificate, alg: string, algName: string, label = which === "end-entity" ? "end entity" : which): string {
    const ref = `public-key/${which}`;
    const spki = seq(cert.spkiAlgorithm.raw, bitString(cert.publicKey));
    this.components.push({ type: "cryptographic-asset", "bom-ref": ref,
      name: `${algName} public key of the ${label}`,
      cryptoProperties: { assetType: "related-crypto-material", relatedCryptoMaterialProperties: {
        type: "public-key", id: hex(subjectKeyId(cert) ?? sha256(cert.publicKey).subarray(0, 20)),
        fingerprint: { alg: "SHA-256", content: hex(sha256(spki)) },
        // Not algorithmRef, which CycloneDX 1.7 deprecates for this list.
        relatedCryptographicAssets: [{ type: "algorithm", ref: alg }],
      }, oid: cert.spkiOid } });
    this.dependsOn.set(ref, []);
    return ref;
  }

  add(component: CdxComponent, dependsOn: string[]): void {
    this.components.push(component);
    this.dependsOn.set(component["bom-ref"], dependsOn);
  }

  /** The BOM, the algorithms' functions settled, the libraries and the page with what each provides. */
  bom(subject: CdxComponent, at: Date, random: (n: number) => Uint8Array): Cbom {
    for (const { component, alg, fns } of this.algorithms.values()) {
      // What was performed in this tab, by software in the page's memory; an algorithm named but not run has neither.
      if (!alg.by.length || !fns.size) continue;
      const props = component.cryptoProperties!.algorithmProperties!;
      props.executionEnvironment = "software-plain-ram";
      props.cryptoFunctions = FUNCTIONS.filter((f) => fns.has(f));
      component.evidence = { identity: [{ field: "name", confidence: 1, concludedValue: component.name,
        methods: [{ technique: "instrumentation", confidence: 1, value: `called by the lab's code in this tab: ${props.cryptoFunctions.join(", ")}` }],
        tools: [CBOM_TOOL_REF] }] };
    }
    const libraries: CdxComponent[] = [];
    const deps: CdxDependency[] = [];
    for (const pkg of Object.keys(LIBRARY_OF) as (keyof typeof LIBRARY_OF)[]) {
      const provides = this.provided.get(pkg);
      if (!provides) continue;
      const version = __NOBLE_VERSIONS__[pkg];
      const ref = purl(pkg, version);
      libraries.push({ type: "library", "bom-ref": ref, group: "@noble", name: pkg.slice("@noble/".length), version,
        description: `${LIBRARY_OF[pkg]}, as installed in this build`, purl: ref, licenses: [{ license: { id: "MIT" } }] });
      deps.push({ ref, provides });
    }
    const webCrypto = this.provided.get("web-crypto");
    if (webCrypto) {
      libraries.push({ type: "platform", "bom-ref": WEB_CRYPTO_REF, name: "Web Crypto API",
        description: "This browser's own: it made the RSA keys and signatures. Which browser, and its version, are not recorded" });
      deps.push({ ref: WEB_CRYPTO_REF, provides: webCrypto });
    }
    const pageProvides = this.provided.get("page") ?? [];
    return {
      $schema: SCHEMA,
      bomFormat: "CycloneDX",
      specVersion: SPEC_VERSION,
      serialNumber: uuidUrn(random),
      version: 1,
      metadata: {
        timestamp: dateTime(at),
        tools: { components: [{ type: "application", "bom-ref": CBOM_TOOL_REF, name: "pqcqkd-webui-frontend CBOM writer",
          description: "src/lib/cbom/cbom.ts, run in this browser" }] },
        component: subject,
      },
      components: [...this.components, ...libraries],
      dependencies: [
        { ref: subject["bom-ref"], dependsOn: libraries.map((l) => l["bom-ref"]), ...(pageProvides.length ? { provides: pageProvides } : {}) },
        ...[...this.dependsOn].map(([ref, on]) => (on.length ? { ref, dependsOn: on } : { ref })),
        ...deps,
      ],
      // The libraries' own dependencies, and the page's other than its cryptography, are not listed.
      compositions: [{ aggregate: "incomplete", dependencies: [subject["bom-ref"], ...libraries.map((l) => l["bom-ref"])] }],
    };
  }
}

/** The writer itself, named in metadata.tools and as the tool behind each algorithm's identity evidence. */
export const CBOM_TOOL_REF = "tool/cbom";

/** A random (version 4) UUID as the urn:uuid: serial number CycloneDX asks for (RFC 9562 section 5.4). */
export function uuidUrn(random: (n: number) => Uint8Array): string {
  const b = random(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = hex(b);
  return `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

const browserRandom = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** The chain's algorithms, certificates and public keys; `leafSigns` when the end entity's key signs too (in /tls). */
function addChain(inv: Inventory, chain: Chain, leafSigns: boolean) {
  const rootAlg = inv.algorithm(labAlgorithm(chain.root.alg), ["keygen", "sign", "verify"]);
  const leafAlg = inv.algorithm(labAlgorithm(chain.leaf.alg), leafSigns ? ["keygen", "sign", "verify"] : ["keygen"]);
  // The key identifiers: the leftmost 160 bits of SHA-256 of the subjectPublicKey (RFC 7093 section 2, method 1).
  inv.algorithm(SHA2["SHA-256"], ["digest"]);
  const rootKey = inv.publicKey("root", chain.root.cert, rootAlg, chain.root.alg.name);
  const leafKey = inv.publicKey("end-entity", chain.leaf.cert, leafAlg, chain.leaf.alg.name);
  const root = inv.certificate("root", chain.root.cert, rootAlg, rootKey);
  const leaf = inv.certificate("end-entity", chain.leaf.cert, rootAlg, leafKey, root);
  return { rootAlg, leafAlg, root, leaf };
}

const SIMULATION = "A page of the pqc-qkd-hybrid WebUI, run in this browser tab: a simulation, not the running stack. "
  + "Its keys were made here from fresh random bytes and kept nowhere.";

/** The CBOM of a chain /pki made. */
export function pkiCbom(chain: Chain, at = new Date(), random = browserRandom): Cbom {
  const inv = new Inventory();
  addChain(inv, chain, false);
  return inv.bom({ type: "application", "bom-ref": "application/pki-lab", name: "PKI Lab (/pki)",
    description: `${SIMULATION} It made a root of ${chain.root.alg.name} and an end entity of ${chain.leaf.alg.name} it signed; `
      + "its own code puts composite signatures together (RFC 10073) and checks the chain" }, at, random);
}

/** The CBOM of a handshake /tls finished; it throws for one that stopped. */
export function tlsCbom(run: HandshakeResult, chain: Chain, at = new Date(), random = browserRandom): Cbom {
  if (run.alert || !run.client?.schedule) throw new Error("the handshake did not finish, so there is no handshake to describe");
  const inv = new Inventory();
  const group: Alg = { x25519: X25519, X25519MLKEM768, SecP256r1MLKEM768: SECP256R1MLKEM768, SecP384r1MLKEM1024: SECP384R1MLKEM1024,
    MLKEM1024X448 }[run.group];
  const groupRef = inv.algorithm(group, group === X25519 ? ["keygen", "keyderive"] : ["keygen", "encapsulate", "decapsulate"]);
  const hkdf = inv.algorithm(HKDF_SHA256, ["keyderive"]);
  const hmac = inv.algorithm(HMAC_SHA256, ["tag", "verify"]);
  const sha = inv.algorithm(SHA2["SHA-256"], ["digest"]);
  const aes = inv.algorithm(AES_128_GCM, ["encrypt", "decrypt"]);
  const leafAlg = chain.leaf.alg;
  if (leafAlg.kind !== "ml-dsa") throw new Error("/tls signs its CertificateVerify with ML-DSA alone");
  const c = addChain(inv, chain, true);
  // The certificate the server accepted from the client, if it asked for one, and the client CA it is from.
  const { certificate, ca } = run.clientAuth ?? {};
  const client: string[] = [];
  if (certificate && ca) {
    const [caAlg, alg] = [ca, certificate].map((x) => mlDsa(mlDsaSet(x.spkiOid)));
    const caAlgRef = inv.algorithm(caAlg, ["keygen", "sign", "verify"]);
    const algRef = inv.algorithm(alg, ["keygen", "sign", "verify"]);
    const caRef = inv.certificate("client-ca", ca, caAlgRef, inv.publicKey("client-ca", ca, caAlgRef, caAlg.name, "client CA"));
    client.push(inv.certificate("client", certificate, caAlgRef, inv.publicKey("client", certificate, algRef, alg.name), caRef), caRef);
  }
  inv.add({ type: "cryptographic-asset", "bom-ref": "protocol/tls-1.3", name: "TLS 1.3",
    description: `One full handshake, both ends in this tab, over ${run.group}: the server's ${chain.leaf.alg.name} certificate and `
      + `CertificateVerify, ${client.length ? "the client's too, " : ""}the key schedule of RFC 9846 section 7.1 and both `
      + "Finished messages, in records sealed with AES-128-GCM, with one line of application data each way",
    cryptoProperties: { assetType: "protocol", protocolProperties: { type: "tls", version: "1.3",
      cipherSuites: [{ name: "TLS_AES_128_GCM_SHA256", algorithms: [aes, sha], identifiers: ["0x1301"],
        tlsGroups: [run.group], tlsSignatureSchemes: [SCHEME[leafAlg.name]] }],
      relatedCryptographicAssets: [
        { type: "algorithm", ref: groupRef }, { type: "algorithm", ref: c.leafAlg }, { type: "algorithm", ref: hkdf },
        { type: "algorithm", ref: hmac }, { type: "certificate", ref: c.leaf }, { type: "certificate", ref: c.root },
        ...client.map((ref): CdxRelated => ({ type: "certificate", ref })),
      ] } } }, [groupRef, c.leafAlg, hkdf, hmac, sha, aes, c.leaf, ...client.slice(0, 1)]);
  return inv.bom({ type: "application", "bom-ref": "application/tls-lab", name: "TLS Lab (/tls)",
    description: `${SIMULATION} Its own code runs the TLS 1.3 handshake and puts the shares and the secret of RFC 10024's `
      + "hybrids together" }, at, random);
}

/** /ca's tiers as the CBOM names them: the reference's stem and how a public key's name says whose it is. */
const CA_TIERS = [
  { id: "root", label: "root" }, { id: "intermediate", label: "intermediate CA" },
  { id: "issuing-ca", label: "issuing CA" }, { id: "end-entity", label: "end entity" },
] as const;

/** Each algorithm once, where two roles share one (an issuing CA and an end entity both ML-DSA-44, say). */
const algorithmsOnce = (refs: string[]): CdxRelated[] => [...new Set(refs)].map((ref) => ({ type: "algorithm", ref }));

/**
 * The Merkle tree certificate section's CA certificate (unsigned, RFC 9925) and the certificate it sent and the relying
 * party accepted, for the end entity's key.
 */
export interface MtcMade { caCertificate: Uint8Array; certificate: Uint8Array }

/**
 * What /ca finished besides its hierarchy: the last CMP runs (the ML-KEM certificate's, and the MAC-protected one's) and
 * the last ACME run, each only if it ended with a certificate; the token
 * section's hierarchy, whose issuing CA's key the model token holds; and the Merkle tree certificate section's certificates.
 */
export interface CaRuns {
  cmp?: CmpRun | null;
  /** The exchange of an end entity without a certificate, its messages protected with PBMAC1. */
  cmpMac?: CmpMacRun | null;
  acme?: { run: AcmeRun; alg: AccountAlg } | null;
  token?: Hierarchy | null;
  mtc?: MtcMade | null;
  ocsp?: OcspRun | null;
}

/** extendedKeyUsage, as CycloneDX 1.7's common extension, its purposes by the names OpenSSL prints. */
function extendedKeyUsageOf(cert: Certificate): { commonExtensionName: string; commonExtensionValue: string }[] {
  const e = cert.extensions.find((x) => x.oid === OCSP_OID.extKeyUsage);
  if (!e) return [];
  const names: Record<string, string> = { [OCSP_OID.ocspSigning]: "OCSP Signing", [ID_KP_SERVER_AUTH]: "TLS Web Server Authentication",
    [ID_KP_CLIENT_AUTH]: "TLS Web Client Authentication" };
  const purposes = decodeDer(e.value).children.map((c) => names[readOid(c)] ?? readOid(c));
  return [{ commonExtensionName: "extendedKeyUsage", commonExtensionValue: `${e.critical ? "critical, " : ""}${purposes.join(", ")}` }];
}

/**
 * SHA-1 in the one role it has in OCSP here: the ResponderID's KeyHash, the hash of the signer's public key (RFC 6960
 * section 4.2.1, byKey). It signs nothing. id-sha1 (1.3.14.3.2.26).
 */
const OCSP_KEYHASH_SHA1: Alg = { name: "SHA-1", primitive: "hash", family: "SHA-1", oid: OCSP_OID.sha1,
  description: "SHA-1 as OCSP's KeyHash: the ResponderID byKey names the signer by the SHA-1 of its public key (RFC 6960 section 4.2.1)",
  by: ["@noble/hashes"] };

const whole = (h: Hierarchy) => !h.broken && !!h.crl && h.tiers.every((t) => t.cert);

/**
 * The CBOM of what /ca made: its hierarchy of four tiers, whose issuing CA also signs the CRL; the CMP exchange,
 * if the CA published the certificate it encrypted to the end entity's new ML-KEM key (RFC 9810, RFC 9629, RFC
 * 9936); the CMP exchange protected with PBMAC1, if the CA published the certificate of the end entity that held
 * none; and the ACME exchange, if the client got its certificate (RFC 8555). A broken hierarchy has none, as a
 * stopped handshake has none on /tls: it throws. A run whose certificate another issuing CA signed (the last run, made
 * under a hierarchy since replaced) is left out. The token section's hierarchy goes in when it is whole, and the Merkle
 * tree certificate section's certificates when the relying party accepted the one sent and it carries this hierarchy's
 * end entity's key; the description names a section left out.
 */
export function caCbom(h: Hierarchy, runs: CaRuns = {}, at = new Date(), random = browserRandom): Cbom {
  if (!whole(h)) throw new Error("the hierarchy was broken, so there is no hierarchy to describe");
  const inv = new Inventory();
  // Each tier makes its key and signs: the root itself and the intermediate, each CA the tier below, the issuing CA
  // its CRL and its CMP messages, each tier below the root its request, and the end entity its CMP messages too.
  const algs = h.tiers.map((t) => inv.algorithm(labAlgorithm(t.party.alg), ["keygen", "sign", "verify"]));
  // The key identifiers: the leftmost 160 bits of SHA-256 of the subjectPublicKey (RFC 7093 section 2, method 1).
  inv.algorithm(SHA2["SHA-256"], ["digest"]);
  const certs: string[] = [];
  const keys: string[] = [];
  h.tiers.forEach((t, i) => {
    keys.push(inv.publicKey(CA_TIERS[i].id, t.cert!, algs[i], t.party.alg.name, CA_TIERS[i].label));
    certs.push(inv.certificate(CA_TIERS[i].id, t.cert!, algs[i ? i - 1 : 0], keys[i], i ? certs[i - 1] : undefined));
  });
  const [, , issuingAlg, eeAlg] = algs;
  const issuingCert = certs[2];
  const made: string[] = [];
  // A run belongs to this hierarchy when its certificate names this issuing CA's key: the page runs CMP and ACME again
  // after a new hierarchy, and until they finish it still holds the last runs, made under the old one.
  const issuingKeyId = subjectKeyId(h.tiers[2].cert!);
  const fromThisCa = (cert: Certificate) => {
    const aki = authorityKeyId(cert);
    return !!aki && !!issuingKeyId && equalBytes(aki, issuingKeyId);
  };

  const cmp = runs.cmp;
  const cmpCert = cmp && cmp.published && cmp.certificate && !cmp.stop ? readCertificate(cmp.certificate) : undefined;
  if (cmp && cmpCert && fromThisCa(cmpCert)) {
    const set = cmp.set.name;
    const kem = inv.algorithm(ML_KEM[set], ["keygen", "encapsulate", "decapsulate"]);
    const hkdf = inv.algorithm(HKDF_SHA256_CMS, ["keyderive"]);
    const wrap = inv.algorithm(aesKw(MANDATORY_WRAP[set].kekLength === 16 ? 128 : 256), ["encrypt", "decrypt"]);
    const content = inv.algorithm(aesCbc(set === "ML-KEM-512" ? 128 : 256), ["encrypt", "decrypt"]);
    const hash = inv.algorithm(CERT_HASH_ALG[certHashFor(h.tiers[2].party.alg.oid).hash.name], ["digest"]);
    const key = inv.publicKey("cmp-end-entity", cmpCert, kem, set, "end entity, by CMP");
    const issued = inv.certificate("cmp-end-entity", cmpCert, issuingAlg, key, issuingCert);
    inv.add({ type: "cryptographic-asset", "bom-ref": "protocol/cmp", name: "CMP",
      description: `RFC 9810 (cmp2021): the end entity's cr for an ${set} key, protected with its ${h.tiers[3].party.alg.name} key; the `
        + `issuing CA's cp, protected with its ${h.tiers[2].party.alg.name} key, carrying the certificate in an EnvelopedData whose `
        + "KEMRecipientInfo (RFC 9629) encapsulates to the new key; certConf with the certificate's hash; pkiconf",
      cryptoProperties: { assetType: "protocol", protocolProperties: { type: "other", version: "cmp2021",
        relatedCryptographicAssets: [...algorithmsOnce([eeAlg, issuingAlg, kem, hkdf, wrap, content, hash]), { type: "certificate", ref: issued }],
      } } }, [...new Set([eeAlg, issuingAlg, kem, hkdf, wrap, content, hash, issued])]);
    made.push(`an ${set} certificate by CMP (RFC 9810), encrypted to the end entity's new key (RFC 9629, RFC 9936)`);
  }

  // The exchange of an end entity that held no certificate: its new ML-DSA key, which signs the proof of possession; the
  // certificate; and PBMAC1 with the PBKDF2 and HMAC it is made of, named with the parameters the request chose, which
  // every message of the exchange was protected and checked with. The shared secret is not in it, nor any key.
  const mac = runs.cmpMac;
  const macCert = mac && mac.published && mac.certificate && !mac.stop && !mac.tamper ? readCertificate(mac.certificate) : undefined;
  if (mac && macCert && fromThisCa(macCert)) {
    const set = ML_DSA[macCert.spkiOid];
    const chosen: Pbmac1Named = { hash: mac.choice.hash, iterations: mac.choice.iterations,
      keyLength: mac.choice.keyLength ?? { "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 }[mac.choice.hash] };
    const keyAlg = inv.algorithm(mlDsa(set), ["keygen", "sign", "verify"]);
    const pbmac1 = inv.algorithm(pbmac1Of(chosen), ["tag"]);
    const pbkdf2 = `algorithm/${pbkdf2Of(chosen).name}`;
    const hmac = `algorithm/${hmacOf(chosen.hash).name}`;
    const hash = inv.algorithm(CERT_HASH_ALG[certHashFor(h.tiers[2].party.alg.oid).hash.name], ["digest"]);
    const key = inv.publicKey("cmp-mac-end-entity", macCert, keyAlg, set.name, "end entity without a certificate, by CMP");
    const issued = inv.certificate("cmp-mac-end-entity", macCert, issuingAlg, key, issuingCert);
    inv.add({ type: "cryptographic-asset", "bom-ref": "protocol/cmp-pbmac1", name: "CMP, protected with PBMAC1",
      description: `RFC 9810 (cmp2021), the message flow of its Appendix C.4: an end entity that holds no certificate sends ir for a new ${set.name} `
        + "key, with proof of possession by a signature of that key; the issuing CA answers with ip, the certificate in the clear and the root in "
        + "caPubs; certConf with the certificate's hash; pkiconf. Each of the four is protected with PBMAC1 (RFC 9481 section 6.1.2) from a "
        + "shared secret, on this page a published lab value; the secret is not in this CBOM",
      cryptoProperties: { assetType: "protocol", protocolProperties: { type: "other", version: "cmp2021",
        relatedCryptographicAssets: [...algorithmsOnce([pbmac1, pbkdf2, hmac, keyAlg, issuingAlg, hash]), { type: "certificate", ref: issued }],
      } } }, [...new Set([pbmac1, pbkdf2, hmac, keyAlg, issuingAlg, hash, issued])]);
    made.push(`an ${set.name} certificate by CMP for an end entity that held none, its messages protected with PBMAC1 (RFC 9481 section 6.1.2)`);
  }

  const acme = runs.acme;
  const acmeCert = acme && acme.run.chain?.length && !acme.run.stop ? readCertificate(acme.run.chain[0]) : undefined;
  if (acme && acmeCert && fromThisCa(acmeCert)) {
    const account = acme.alg === ES256
      ? inv.algorithm(traditional({ kind: "ecdsa", curve: "P-256" }), ["keygen", "sign", "verify"])
      : inv.algorithm(mlDsa(Object.values(ML_DSA).find((s) => s.name === acme.alg)!), ["keygen", "sign", "verify"]);
    const certAlg = inv.algorithm(mlDsa(ML_DSA[acmeCert.spkiOid]), ["keygen", "sign", "verify"]);
    const key = inv.publicKey("acme-end-entity", acmeCert, certAlg, ML_DSA[acmeCert.spkiOid].name, "end entity, by ACME");
    const r = acme.run.revoked;
    const issued = inv.certificate("acme-end-entity", acmeCert, issuingAlg, key, issuingCert, r && `revoked by ACME (RFC 8555 section 7.6), `
      + `the request signed with ${r === "certificate" ? "the certificate's own key" : "the account key"}`
      + `${acme.run.revokedReason === undefined ? "" : `, reason ${REASON[acme.run.revokedReason] ?? acme.run.revokedReason} (RFC 5280 section 5.3.1)`}`);
    const next = acme.run.renewal?.chain && readCertificate(acme.run.renewal.chain[0]);
    const renewed = next && inv.certificate("acme-renewed", next, issuingAlg,
      inv.publicKey("acme-renewed", next, certAlg, ML_DSA[next.spkiOid].name, "end entity, renewed by ACME"), issuingCert);
    const certificates = [issued, ...(renewed ? [renewed] : [])];
    inv.add({ type: "cryptographic-asset", "bom-ref": "protocol/acme", name: "ACME",
      description: `RFC 8555: requests signed as JWS (RFC 7515) with an ${acme.alg} account key`
        + `${acme.alg === ES256 ? "" : " (an AKP key, RFC 9964)"}, http-01 with the key authorization (the token and the key's `
        + "SHA-256 thumbprint, RFC 7638), and finalize with an ML-DSA-44 CSR"
        + `${acme.run.rolledOver ? "; then the account key changed to another of its algorithm (section 7.3.5)" : ""}`
        + `${r ? "; then the certificate revoked (section 7.6)" : ""}`
        + `${renewed ? "; then the certificate renewed, for a new key, by an order that names it in replaces (RFC 9773)" : ""}; the server is a model`,
      cryptoProperties: { assetType: "protocol", protocolProperties: { type: "other",
        relatedCryptographicAssets: [...algorithmsOnce([account, certAlg, issuingAlg]), ...certificates.map((ref) => ({ type: "certificate", ref }))],
      } } }, [...new Set([account, certAlg, issuingAlg, ...certificates])]);
    made.push(`an ML-DSA-44 certificate by ACME (RFC 8555) with an ${acme.alg} account key`);
  }

  // The OCSP exchange about the end entity, when it ran unbroken and the client took the answer: the delegate's key and
  // certificate when a delegate signed, and the protocol with its signature algorithm, SHA-256 (the CertID) and SHA-1
  // (the ResponderID's KeyHash). It belongs to this hierarchy when its CertID hashes this issuing CA's key.
  const ocsp = runs.ocsp;
  const ocspCertId = ocsp?.readRequest.certIds[0];
  if (ocsp && !ocsp.tamper && ocsp.readResponse.basic && ocsp.checks.every((c) => c.ok) && ocspCertId
    && equalBytes(ocspCertId.issuerKeyHash, sha256(h.tiers[2].cert!.publicKey))) {
    const hashAlg = inv.algorithm(SHA2["SHA-256"], ["digest"]);
    const keyHashAlg = inv.algorithm(OCSP_KEYHASH_SHA1, ["digest"]);
    let signerAlg = issuingAlg;
    let signerCert = issuingCert;
    if (ocsp.delegate) {
      const d = readCertificate(ocsp.delegate);
      signerAlg = inv.algorithm(mlDsa(ML_DSA[d.spkiOid]), ["keygen", "sign", "verify"]);
      const key = inv.publicKey("ocsp-responder", d, signerAlg, ML_DSA[d.spkiOid].name, "delegated OCSP responder");
      signerCert = inv.certificate("ocsp-responder", d, issuingAlg, key, issuingCert);
    }
    inv.add({ type: "cryptographic-asset", "bom-ref": "protocol/ocsp", name: "OCSP",
      description: "RFC 6960 in RFC 9919's profile: a request for the end entity, its CertID hashed with SHA-256 and a 32-octet nonce "
        + `(RFC 9654); the answer signed by ${ocsp.delegate ? "a delegated responder (id-kp-OCSPSigning, id-pkix-ocsp-nocheck)" : "the issuing CA"}, `
        + "ResponderID byKey (the SHA-1 of the signer's key); the responder is a model",
      cryptoProperties: { assetType: "protocol", protocolProperties: { type: "other",
        relatedCryptographicAssets: [...algorithmsOnce([signerAlg, hashAlg, keyHashAlg]), { type: "certificate", ref: signerCert }],
      } } }, [...new Set([signerAlg, hashAlg, keyHashAlg, signerCert])]);
    made.push(`an OCSP answer about the end entity (RFC 6960), signed by ${ocsp.delegate ? "a delegated responder" : "the issuing CA"}`);
  }

  // The token section: a second hierarchy of four tiers, whose issuing CA signs through the model token's C_Sign.
  const token = runs.token;
  const tokenIn = !!token && whole(token);
  if (token && tokenIn) {
    const talgs = token.tiers.map((t) => inv.algorithm(labAlgorithm(t.party.alg), ["keygen", "sign", "verify"]));
    const tcerts: string[] = [];
    token.tiers.forEach((t, i) => {
      const label = i === 2 ? "issuing CA, its private key in the model token" : `${CA_TIERS[i].label}, of the token section`;
      const key = inv.publicKey(`token-${CA_TIERS[i].id}`, t.cert!, talgs[i], t.party.alg.name, label);
      tcerts.push(inv.certificate(`token-${CA_TIERS[i].id}`, t.cert!, talgs[i ? i - 1 : 0], key, i ? tcerts[i - 1] : undefined));
    });
    made.push(`a second hierarchy whose issuing CA's ${token.tiers[2].party.alg.name} key the model token holds and signs with`);
  }

  // The Merkle tree certificate section: its CA's certificate, unsigned (RFC 9925), and the certificate the relying party
  // accepted, whose subject key is the end entity's (the section's site is the end entity): the same public key as the
  // end entity's certificate, whichever of the 21 algorithms it is, named once. A certificate for another key, made before
  // the hierarchy was made again and the section with it, is left out, as a CMP or ACME run under a replaced one is.
  const mtc = runs.mtc;
  const site = mtc ? readCertificate(mtc.certificate) : undefined;
  const ee = h.tiers[3].cert!;
  const mtcIn = !!site && site.spkiOid === ee.spkiOid && equalBytes(site.publicKey, ee.publicKey);
  if (mtc && site && mtcIn) {
    const caCert = readCertificate(mtc.caCertificate);
    const cosigner = inv.algorithm(mlDsa(ML_DSA[caCert.spkiOid]), ["keygen", "sign", "verify"]);
    // The cosignatures' set, as the Merkle Tree CA extension's sigAlg names it (section 5.5).
    const proof = inv.algorithm(mtcProof(mlDsaSet(readMtcCaCertificate(mtc.caCertificate).cosignerAlgorithm)), ["sign", "verify"]);
    const caKey = inv.publicKey("mtc-ca", caCert, cosigner, ML_DSA[caCert.spkiOid].name, "Merkle Tree CA's cosigner");
    const caRef = inv.certificate("mtc-ca", caCert, undefined, caKey);
    inv.certificate("mtc-site", site, proof, keys[3], caRef);
    made.push(`a Merkle tree certificate (${MTC_DRAFT}) for the end entity's key under its CA's unsigned certificate (RFC 9925)`);
  }
  const left = [...(tokenIn ? [] : ["token section"]), ...(mtcIn ? [] : ["Merkle tree certificate section"])];

  return inv.bom({ type: "application", "bom-ref": "application/ca-lab", name: "CA Lab (/ca)",
    description: `${SIMULATION} It made a hierarchy of ${h.tiers.map((t) => t.party.alg.name).join(", ")} and the issuing CA's CRL`
      + `${made.length ? `, and ${made.join(", and ")}` : ""}; its own code puts composite signatures together (RFC 10073) and checks `
      + `each path${left.length ? `. Not in it: the ${left.join(" and the ")}, which had finished nothing to describe` : ""}` }, at, random);
}

// -- /pgp ---------------------------------------------------------------------------

/** id-sha3-256 (2.16.840.1.101.3.4.2.8, under the hashAlgs arc of oids.ts): multiKeyCombine's hash. */
const SHA3_256: Alg = { name: "SHA3-256", primitive: "hash", family: "SHA-3", parameterSetIdentifier: "256",
  oid: "2.16.840.1.101.3.4.2.8", by: ["@noble/hashes"] };
/** The hash of a version 6 fingerprint (RFC 9580 section 5.5.4) and of the signature's data digest (hash algorithm 8). */
const PGP_SHA256: Alg = { ...SHA2["SHA-256"], description: "SHA2-256: each version 6 key's fingerprint (RFC 9580 section 5.5.4) "
  + "and the data digest both halves of a signature sign (hash algorithm 8)" };
/** RFC 9980 section 5.2: public-key algorithm 30, Ed25519 and ML-DSA-65 over the same digest; valid only if both are. */
const PGP_SIGNATURE: Alg = { name: "ML-DSA-65+Ed25519", primitive: "combiner",
  description: "RFC 9980 section 5.2 (OpenPGP public-key algorithm 30): an Ed25519 and an ML-DSA-65 signature, with an empty "
    + "context, of the same SHA2-256 data digest (RFC 9580 section 5.2.4); valid only if both halves are",
  parts: [{ alg: mlDsa(ML_DSA["2.16.840.1.101.3.4.3.18"]), fns: same }, { alg: traditional({ kind: "ed25519" }), fns: same },
    { alg: PGP_SHA256, fns: digest }], by: ["page"] };
const X25519_PGP: Alg = { ...X25519, description: "RFC 7748: each subkey's X25519 key, and in each PKESK a fresh ephemeral one (RFC 9980 section 4.2)" };
/** RFC 9980 section 4.2: public-key algorithm 35, ML-KEM-768 and X25519 combined into one key-encryption key. */
const PGP_KEM: Alg = { name: "ML-KEM-768+X25519", primitive: "combiner",
  description: "RFC 9980 section 4.2 (OpenPGP public-key algorithm 35): an ML-KEM-768 encapsulation and an X25519 exchange with "
    + "an ephemeral key, combined into the key-encryption key by multiKeyCombine, SHA3-256 of both key shares, the X25519 "
    + "ciphertext and public key, the algorithm ID and a domain separator (section 4.2.1)",
  parts: [{ alg: ML_KEM_768, fns: same }, { alg: X25519_PGP, fns: () => ["keygen", "keyderive"] },
    { alg: SHA3_256, fns: (own) => (own.includes("encapsulate") || own.includes("decapsulate") ? ["digest"] : []) }], by: ["page"] };
const PGP_KW: Alg = { ...aesKw(256), description: "RFC 3394 key wrap of the session key with the key-encryption key (RFC 9980 "
  + "section 4.2), whose integrity check refuses a key wrapped with another one" };
/** AES-256 with OCB, as a version 2 SEIPD uses it; the registry's ae variant "AES[-(128|192|256)]-OCB[-{tagLength}]" (RFC 7253). */
const PGP_OCB: Alg = { name: "AES-256-OCB", primitive: "ae", family: "AES", parameterSetIdentifier: "256", mode: "other",
  description: "OCB (RFC 7253) as a version 2 SEIPD uses it (RFC 9580 section 5.13.2): chunks of 4,096 octets, each with a "
    + "16-octet tag, then a final tag over the length. The page's own OCB, on @noble/ciphers' AES block cipher; CycloneDX "
    + "1.7's list of modes has no OCB, so the mode is other", by: ["page", "@noble/ciphers"] };
const PGP_HKDF: Alg = { ...HKDF_SHA256, description: "RFC 5869, as a version 2 SEIPD derives its message key and IV from the "
  + "session key, salted with the packet's salt (RFC 9580 section 5.13.2)" };

/**
 * The CBOM of what /pgp made: Alice's and Bob's version 6 keys, each an ML-DSA-65+Ed25519 primary key and an
 * ML-KEM-768+X25519 subkey (RFC 9980), Alice's message to Bob and her detached signature, as one protocol. A key
 * appears as its key ID (the fingerprint's first eight octets, RFC 9580 section 5.5.4) and its fingerprint, SHA-256
 * of the key packet. A run some way of breaking it changed has none, as a stopped handshake has none on /tls: it
 * throws. Carol's key, made only to check a signature with the wrong key, is left out, and the description says so.
 */
export function pgpCbom(run: PgpRun, at = new Date(), random = browserRandom): Cbom {
  if (run.tamper || run.stopped || !run.inner?.valid || !run.detachedCheck.valid) {
    throw new Error("the run was broken, so there is no finished exchange to describe");
  }
  const inv = new Inventory();
  const signature = inv.algorithm(PGP_SIGNATURE, ["keygen", "sign", "verify"]);
  const kem = inv.algorithm(PGP_KEM, ["keygen", "encapsulate", "decapsulate"]);
  const wrap = inv.algorithm(PGP_KW, ["encrypt", "decrypt"]);
  const hkdf = inv.algorithm(PGP_HKDF, ["keyderive"]);
  const ocb = inv.algorithm(PGP_OCB, ["encrypt", "decrypt"]);
  const sha = inv.algorithm(PGP_SHA256, ["digest"]);
  const keys: string[] = [];
  for (const [who, key] of [["alice", run.alice], ["bob", run.bob]] as const) {
    const name = who === "alice" ? "Alice" : "Bob";
    for (const [part, half, alg, algName, label] of [
      ["primary", key.primary, signature, PGP_SIGNATURE.name, `${name}'s primary key`],
      ["subkey", key.sub, kem, PGP_KEM.name, `${name}'s subkey`],
    ] as const) {
      const ref = `public-key/${who}-${part}`;
      inv.add({ type: "cryptographic-asset", "bom-ref": ref, name: `${algName} public key of ${label}`,
        cryptoProperties: { assetType: "related-crypto-material", relatedCryptoMaterialProperties: {
          type: "public-key", id: hex(half.fingerprint.subarray(0, 8)),
          fingerprint: { alg: "SHA-256", content: hex(half.fingerprint) },
          relatedCryptographicAssets: [{ type: "algorithm", ref: alg }],
        } } }, []);
      keys.push(ref);
    }
  }
  inv.add({ type: "cryptographic-asset", "bom-ref": "protocol/openpgp", name: "OpenPGP",
    description: "RFC 9580 with RFC 9980's composites: Alice's version 6 PKESK to Bob's subkey and a version 2 SEIPD (AES-256, "
      + "OCB, 4,096-octet chunks) holding a one-pass signature, the Literal Data and her signature; a detached text signature; "
      + "each certificate's direct key and subkey binding signatures; Bob's read of the message and the check of both signatures",
    cryptoProperties: { assetType: "protocol", protocolProperties: { type: "other",
      relatedCryptographicAssets: [...algorithmsOnce([signature, kem, wrap, hkdf, ocb, sha]), ...keys.map((ref) => ({ type: "publicKey", ref }))],
    } } }, [signature, kem, wrap, hkdf, ocb, sha, ...keys]);
  return inv.bom({ type: "application", "bom-ref": "application/pgp-lab", name: "OpenPGP Lab (/pgp)",
    description: `${SIMULATION} It made Alice's and Bob's version 6 keys, each an ML-DSA-65+Ed25519 primary key and an `
      + "ML-KEM-768+X25519 subkey, encrypted and signed Alice's text to Bob, signed it again apart, and read the message back "
      + "as Bob; its own code puts RFC 9980's composites together and runs OCB. Not in it: Carol's key, made only to check a "
      + "signature with the wrong key" }, at, random);
}

// -- /dnssec ------------------------------------------------------------------------------------------------------

/**
 * The DNSSEC algorithm of a /dnssec run, named by the registry's pattern for its family: RSASHA256 as
 * RSA-PKCS1-1.5-SHA-256-2048 (RFC 5702, a 2048-bit modulus), ECDSAP256SHA256 as ECDSA-P-256-SHA-256 (RFC 6605),
 * ED25519 as Ed25519 (RFC 8080) and MLDSA44 as ML-DSA-44, pure, with an empty context (DNSSEC_MLDSA_DRAFT).
 */
function dnssecAlgorithm(n: DnssecAlgorithmNumber): Alg {
  const said = { 8: "DNSSEC algorithm 8, RSASHA256 (RFC 5702)", 13: "DNSSEC algorithm 13, ECDSAP256SHA256 (RFC 6605)",
    15: "DNSSEC algorithm 15, ED25519 (RFC 8080)", 18: `DNSSEC algorithm 18, MLDSA44 (${DNSSEC_MLDSA_DRAFT}, an `
      + "Internet-Draft; IANA registered the number on 2026-08-10): pure ML-DSA-44 with an empty context" }[n];
  const base = n === 18 ? mlDsa(ML_DSA["2.16.840.1.101.3.4.3.17"])
    : traditional(n === 8 ? { kind: "rsa-pkcs1", bits: 2048, hash: "SHA-256" } : n === 13 ? { kind: "ecdsa", curve: "P-256" } : { kind: "ed25519" });
  return { ...base, description: base.description ? `${said}; ${base.description}` : said };
}
/** The digest of a DS record (RFC 4509, digest type 2). */
const DS_SHA256: Alg = { ...SHA2["SHA-256"], description: "SHA-256: the DS digest of the key-signing key, over its owner name and "
  + "DNSKEY RDATA (RFC 4034 section 5.1.4, RFC 4509, digest type 2)" };
/**
 * SHA-1 in the one role it has here: NSEC3's hash of owner names (RFC 5155 section 5, hash algorithm 1, the only one it
 * defines), with the zone's iterations and salt. It signs nothing and is no DS digest. id-sha1 (1.3.14.3.2.26).
 */
const nsec3Sha1 = (iterations: number, saltOctets: number): Alg => ({ name: "SHA-1", primitive: "hash", family: "SHA-1",
  oid: "1.3.14.3.2.26", description: `SHA-1 as NSEC3's hash of owner names, NSEC3 hash algorithm 1 (RFC 5155 section 5): each name of `
    + `the zone hashed with a salt of ${saltOctets} octet${saltOctets === 1 ? "" : "s"} and ${iterations} extra iteration${iterations === 1 ? "" : "s"}, `
    + "the hashes the NSEC3 chain's owner names; not a signature and not the DS's digest", by: ["@noble/hashes"] });

/**
 * The CBOM of what /dnssec made: the zone lab.example. signed with a KSK and a ZSK of one algorithm, the KSK's DS, its
 * denial of existence (NSEC, or NSEC3 with SHA-1 as the hash of its owner names), and the validator's checks of the
 * DNSKEY RRset and of three answers, as one protocol. A key appears as its key tag (RFC 4034 Appendix B) and its SHA-256 DS
 * digest (RFC 4509), the KSK's being the DS's. A run some way of breaking it changed, or one in which a step of the
 * validator failed, has none, as a stopped handshake has none on /tls: it throws. An NXDOMAIN an Opt-Out NSEC3 leaves
 * insecure fails no step, and the protocol's description says so.
 */
export function dnssecCbom(run: DnssecRun, at = new Date(), random = browserRandom): Cbom {
  if (run.tamper || run.validation.firstFailure) throw new Error("the run was broken, so there is no signed zone to describe");
  const inv = new Inventory();
  // The DS's SHA-256 first, so that its description is the one the BOM keeps where the signing algorithm hashes with it too.
  const sha = inv.algorithm(DS_SHA256, ["digest"]);
  const signing = dnssecAlgorithm(run.algorithm);
  const alg = inv.algorithm(signing, ["keygen", "sign", "verify"]);
  const d = run.denial;
  const hashed = d.kind === "nsec3" ? [inv.algorithm(nsec3Sha1(d.iterations, d.salt.length), ["digest"])] : [];
  const z = run.zone;
  const keys = ([["ksk", z.ksk, z.kskTag, "the key-signing key (flags 257)"], ["zsk", z.zsk, z.zskTag, "the zone-signing key (flags 256)"]] as const)
    .map(([id, key, tag, label]) => {
      const ref = `public-key/${id}`;
      inv.add({ type: "cryptographic-asset", "bom-ref": ref, name: `${signing.name} public key of ${label} of ${run.origin}`,
        cryptoProperties: { assetType: "related-crypto-material", relatedCryptoMaterialProperties: {
          type: "public-key", id: `${tag}`,
          fingerprint: { alg: "SHA-256", content: hex(dsDigestOf(run.origin, key)) },
          relatedCryptographicAssets: [{ type: "algorithm", ref: alg }],
        } } }, []);
      return ref;
    });
  const denial = d.kind === "nsec3"
    ? `RFC 5155: an NSEC3PARAM at the apex and NSEC3 records through the names' SHA-1 hashes (salt ${d.salt.length ? `of ${d.salt.length} octets` : "empty"}, `
      + `${d.iterations} iterations${d.optOut ? ", the Opt-Out flag set, so the NXDOMAIN is insecure (RFC 5155 section 9.2)" : ""})`
    : "NSEC records through its names";
  inv.add({ type: "cryptographic-asset", "bom-ref": "protocol/dnssec", name: "DNSSEC",
    description: `RFC 4033, RFC 4034 and RFC 4035: the zone ${run.origin} signed with its KSK over the DNSKEY RRset and its ZSK over `
      + `every other RRset, ${denial}, the KSK's DS (SHA-256) as the validator's trust anchor, and the `
      + "validator's checks of the DNSKEY RRset, an answer, an NXDOMAIN and a no-data response, all in this tab; no query was sent"
      + (run.published.some((r) => r.rdata.type === "SSHFP") ? ". The SSH host keys whose fingerprints it publishes are not listed here" : ""),
    cryptoProperties: { assetType: "protocol", protocolProperties: { type: "other",
      relatedCryptographicAssets: [...algorithmsOnce([alg, sha, ...hashed]), ...keys.map((ref) => ({ type: "publicKey", ref }))],
    } } }, [alg, sha, ...hashed, ...keys]);
  return inv.bom({ type: "application", "bom-ref": "application/dnssec-lab", name: "DNSSEC Lab (/dnssec)",
    description: "A page of the pqc-qkd-hybrid WebUI, run in this browser tab: a model, not a resolver. Its keys were made here "
      + `from fresh random bytes and kept nowhere. It signed the zone ${run.origin}, which no server serves, with algorithm `
      + `${run.algorithm} and ${d.kind === "nsec3" ? "NSEC3" : "NSEC"}, and validated it from its DS; its own code writes the records and checks them as RFC 4035 `
      + `section 5${d.kind === "nsec3" ? " and RFC 5155 section 8 do" : " does"}` },
  at, random);
}

/** The same BOM as saved: a new serial number, and the time it was saved. */
export function stamped(bom: Cbom, at = new Date(), random = browserRandom): Cbom {
  return { ...bom, serialNumber: uuidUrn(random), metadata: { ...bom.metadata, timestamp: dateTime(at) } };
}

/** One row per algorithm, for a page to show the inventory as a reader would read it. */
export interface InventoryRow {
  name: string;
  primitive: string;
  category: number | undefined;
  functions: string[];
  implementedBy: string[];
}

export function inventoryRows(bom: Cbom): InventoryRow[] {
  const byRef = new Map(bom.components.map((c) => [c["bom-ref"], c]));
  const providers = new Map<string, string[]>();
  const label = (ref: string) => {
    if (ref === bom.metadata.component["bom-ref"]) return "this page's own code";
    const c = byRef.get(ref)!;
    return c.type === "library" ? `${c.group}/${c.name} ${c.version}` : c.name;
  };
  for (const d of bom.dependencies) for (const p of d.provides ?? []) providers.set(p, [...(providers.get(p) ?? []), label(d.ref)]);
  return bom.components.filter((c) => c.cryptoProperties?.assetType === "algorithm").map((c) => {
    const a = c.cryptoProperties!.algorithmProperties!;
    return { name: c.name, primitive: a.primitive, category: a.nistQuantumSecurityLevel, functions: a.cryptoFunctions ?? [],
      implementedBy: providers.get(c["bom-ref"]) ?? [] };
  });
}
