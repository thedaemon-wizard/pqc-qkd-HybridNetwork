/**
 * Signers for /pki's CMS section, beside the chain's own end entity: each a fresh key of one of the algorithms the CMS
 * checks take (cmsSigned.ts), and a certificate for it that the chain's root issues, valid for thirty days. The keys
 * are made in the tab and never kept or sent. A time-stamping authority is one too, its certificate carrying
 * id-kp-timeStamping alone in a critical extKeyUsage, as RFC 3161 section 2.3 asks.
 *
 * All of them may share the end entity's subject, so that RFC 5752 counts them as one signer with several signatures
 * (its section 5.2 leaves the matching of identities to the application; cmsSigned.ts matches the subject, or a shared
 * rfc822Name). Ed25519 is here only to show a signer the CMS checks do not take.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256, p384 } from "@noble/curves/nist.js";
import { issue, keyIdentifier, KU, name, setByName, type Party, type SetName } from "./build";
import { DIGEST_BY_NAME, type CmsDigest } from "./cmsDigests";
import { compositeCmsSigner, ecdsaCmsSigner, mlDsaCmsSigner, otherCmsSigner, slhDsaCmsSigner, type CmsSigner } from "./cmsSigned";
import { oid, seq } from "./der";
import { EC_OID, ID_KP_TIME_STAMPING, TRAD_OID } from "./oids";
import { SLH_DSA_BY_NAME } from "./slhDsa";
import { extKeyUsageExt } from "./tsp";
import { readCertificate, type Certificate } from "./x509";

export const LAB_SIGNERS = [
  "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192f",
  "ECDSA P-256", "ECDSA P-384", "Ed25519",
] as const;
export type LabSignerKind = (typeof LAB_SIGNERS)[number];

const DAY_MS = 86_400_000;

export interface IssuedSigner {
  signer: CmsSigner;
  /** The certificate in DER. */
  der: Uint8Array;
}

export interface IssueSignerOptions {
  /** The subject Name in DER; "Lab CMS signer (simulated)" unless given. */
  subject?: Uint8Array;
  /** The digest it uses unless a SignerInfo says another (ECDSA's names its signature algorithm). */
  digest?: CmsDigest;
  /** Extensions after the key identifiers, in DER: an extKeyUsage, a subjectAltName. */
  extensions?: Uint8Array[];
  at?: Date;
  random?: (n: number) => Uint8Array;
}

const browserRandom = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** A key of `kind`, and a certificate `ca` issues for it; a signer of it for the CMS. */
export async function issueSigner(kind: LabSignerKind, ca: Party, o: IssueSignerOptions = {}): Promise<IssuedSigner> {
  const random = o.random ?? browserRandom;
  const at = o.at ?? new Date();
  const subject = o.subject ?? name("Lab CMS signer (simulated)");
  let publicKey: Uint8Array;
  let spkiOid: string;
  let spkiAlgorithm: Uint8Array | undefined;
  let make: (cert: ReturnType<typeof readCertificate>) => CmsSigner;
  if (kind.startsWith("ML-DSA")) {
    const set = setByName(kind as SetName);
    const keys = set.impl.keygen(random(32));
    publicKey = keys.publicKey;
    spkiOid = set.oid;
    make = (cert) => mlDsaCmsSigner(set, keys.secretKey, cert);
  } else if (kind.startsWith("SLH-DSA")) {
    const set = SLH_DSA_BY_NAME[kind];
    const keys = set.impl.keygen(random(set.impl.lengths.seed ?? 3 * set.n));
    publicKey = keys.publicKey;
    spkiOid = set.oid;
    make = (cert) => slhDsaCmsSigner(set, keys.secretKey, cert);
  } else if (kind.startsWith("ECDSA")) {
    const curveName = kind === "ECDSA P-256" ? "P-256" : "P-384";
    const curve = curveName === "P-256" ? p256 : p384;
    const sk = curve.utils.randomSecretKey(random(curve.lengths.seed ?? 48));
    publicKey = curve.getPublicKey(sk, false);
    spkiOid = EC_OID.ecPublicKey;
    spkiAlgorithm = seq(oid(EC_OID.ecPublicKey), oid(EC_OID[curveName]));
    const digest = o.digest ?? DIGEST_BY_NAME[curveName === "P-256" ? "SHA-256" : "SHA-384"];
    make = (cert) => ecdsaCmsSigner(curveName, sk, cert, digest);
  } else {
    const sk = random(32);
    publicKey = ed25519.getPublicKey(sk);
    spkiOid = TRAD_OID.ed25519;
    make = (cert) => otherCmsSigner("Ed25519", TRAD_OID.ed25519, DIGEST_BY_NAME["SHA-512"], cert, (m) => ed25519.sign(m, sk));
  }
  const notBefore = new Date(Math.floor(at.getTime() / 1000) * 1000 - 60_000);
  const der = await issue({
    subject: { alg: { oid: spkiOid }, publicKey, name: subject, keyId: keyIdentifier(publicKey), spkiAlgorithm },
    issuer: ca, notBefore, notAfter: new Date(notBefore.getTime() + 30 * DAY_MS), ca: false, usages: [KU.digitalSignature],
    random, extensions: o.extensions,
  });
  const signer = make(readCertificate(der));
  if (o.digest && !kind.startsWith("ECDSA")) signer.digest = o.digest;
  return { signer, der };
}

/**
 * The chain's own end entity as a CMS signer: Composite-ML-DSA.Sign with the empty context for a composite (RFC 10082
 * section 3.3), ML-DSA.Sign with the empty context for ML-DSA alone (RFC 9882 section 3.2), both as the party signs.
 */
export function partySigner(party: Party & { cert: Certificate }): CmsSigner {
  const alg = party.alg;
  if (alg.kind === "composite") return compositeCmsSigner({ alg: alg.composite, sign: party.sign }, party.cert);
  return { family: "ml-dsa", name: alg.name, cert: party.cert, digest: DIGEST_BY_NAME["SHA-512"], signatureOid: () => alg.oid,
    sign: (m) => party.sign(m) };
}

export interface IssueTsaOptions extends IssueSignerOptions {
  /** Its extKeyUsage critical (RFC 3161 section 2.3 says MUST), and the purposes in it. */
  ekuCritical?: boolean;
  purposes?: readonly string[];
}

/** A time-stamping authority of `kind`: id-kp-timeStamping alone, in a critical extKeyUsage, unless told otherwise. */
export function issueTsa(kind: LabSignerKind, ca: Party, o: IssueTsaOptions = {}): Promise<IssuedSigner> {
  return issueSigner(kind, ca, { ...o, subject: o.subject ?? name("Lab TSA (simulated)"),
    extensions: [extKeyUsageExt(o.purposes ?? [ID_KP_TIME_STAMPING], o.ekuCritical ?? true), ...(o.extensions ?? [])] });
}
