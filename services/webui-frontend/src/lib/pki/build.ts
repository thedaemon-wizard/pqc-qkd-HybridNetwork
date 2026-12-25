/**
 * A two-certificate chain made in the browser, its checks, the ways /pki breaks
 * it, and the ASN.1 rows it draws.
 *
 * The chain is a self-signed root and an end-entity certificate the root signs,
 * each with its own algorithm: ML-DSA alone (RFC 9881), or one of the 18
 * composites of RFC 10073, an ML-DSA and a traditional signature that must both
 * verify. The keys are made in the tab and are never kept or sent: ML-DSA, ECDSA
 * and EdDSA keys from fresh random seeds, RSA keys by the browser's WebCrypto,
 * which only answers asynchronously, so `makeChain` does too. ML-DSA alone signs
 * synchronously, so `makeMlDsaChain` can make the page's first chain before its
 * first render. The key identifiers use RFC 7093 method 1: the leftmost 160 bits
 * of the SHA-256 of the subjectPublicKey.
 *
 * Every check is one of `x509.ts`'s, or a chain check named here (the issuer's
 * name, the key identifiers, basicConstraints and keyUsage). It is not RFC 5280
 * path validation; see `x509.ts`.
 */
import { sha1 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { COMPOSITES, generateComposite, signComposite, type CompositeAlg, type Trad } from "./composite";
import {
  bitString, boolean, context, decode, equalBytes, expect, integer, octetString, oid, readBoolean, readInteger,
  readOid, readTime, seq, set, time, utf8String, hex, tlv, TAG, type DerNode,
} from "./der";
import { ML_DSA, type MlDsaSet } from "./mldsaKeys";
import { OID } from "./oids";
import { traditionalAlgorithmIdentifier, traditionalName } from "./traditional";
import { basicConstraints, checkCertificate, keyUsage, maySignCertificates, readCertificate, type Certificate, type CertCheck } from "./x509";

export const SET_NAMES = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
export type SetName = (typeof SET_NAMES)[number];

export function setByName(name: SetName): MlDsaSet {
  return Object.values(ML_DSA).find((s) => s.name === name)!;
}

/** What a certificate here is signed with: ML-DSA alone, or a composite whose ML-DSA half is `set`. */
export type LabAlg =
  | { kind: "ml-dsa"; name: SetName; oid: string; set: MlDsaSet }
  | { kind: "composite"; name: string; oid: string; set: MlDsaSet; composite: CompositeAlg };
export type Kind = LabAlg["kind"];

/** The three ML-DSA parameter sets, then the 18 composites in RFC 10073's order. */
export const ALGORITHMS: readonly LabAlg[] = [
  ...SET_NAMES.map((name): LabAlg => ({ kind: "ml-dsa", name, oid: setByName(name).oid, set: setByName(name) })),
  ...COMPOSITES.map((c): LabAlg => ({ kind: "composite", name: c.name, oid: c.oid, set: c.mldsa, composite: c })),
];
export const ALGORITHM_BY_NAME: Record<string, LabAlg> = Object.fromEntries(ALGORITHMS.map((a) => [a.name, a]));
export const ALGORITHM_BY_OID: Record<string, LabAlg> = Object.fromEntries(ALGORITHMS.map((a) => [a.oid, a]));

/**
 * Whether an algorithm pairs ML-DSA with ECDSA P-256: from 2027-03-15 Chrome intends to block TLS server certificates
 * that chain to a root in the Chrome Root Store when any CA certificate in the chain has an ECDSA P-256 key (Google,
 * "Keeping HTTPS Connections Safe in Chrome", 2026-12-03; the Chrome Root Program's post to the CCADB public group,
 * 2026-12-04), which /ca notes for its CA tiers. The rule is written for chains to that root store; /ca's are private.
 * Google's post, updated on 2026-12-11, says the change affects only certificates that chain to a root in the Chrome
 * Root Store, and that it will not block P-256 root or intermediate CAs in locally trusted private PKIs: Google's
 * statement on Chrome, which /ca gives as Google's, dated, and does not extend to any other software. Apple (Root
 * Program Policy 2.1, section 1.7.1, effective 2026-12-10), Microsoft (Trusted Root Program, 2026-12-04, a planned
 * removal) and Mozilla (dev-security-policy, 2026-12-11: from 2027-03-15 Firefox refuses publicly trusted chains that
 * include a P-256 signature, leaf certificates with P-256 keys not affected) set their own dates for the CA certificates
 * in their programs; /ca's note gives each as that program's, dated.
 */
export function pairsWithP256(name: string): boolean {
  const a = ALGORITHM_BY_NAME[name];
  return a?.kind === "composite" && a.composite.trad.kind === "ecdsa" && a.composite.trad.curve === "P-256";
}

export function algorithm(name: string): LabAlg {
  const a = ALGORITHM_BY_NAME[name];
  if (!a) throw new Error(`${name} is not an algorithm this lab signs with`);
  return a;
}

/** keyUsage named bits (the keyUsage extension of RFC 5280 section 4.2.1). */
export const KU = { digitalSignature: 0, keyEncipherment: 2, keyCertSign: 5, cRLSign: 6 } as const;
const DAY_MS = 86_400_000;
const ROOT_CN = "Lab root (simulated)";
const LEAF_CN = "Lab end entity (simulated)";

export interface Party {
  alg: LabAlg;
  publicKey: Uint8Array;
  name: Uint8Array;
  keyId: Uint8Array;
  /** ML-DSA.Sign, or Composite-ML-DSA.Sign (RFC 10073 section 3.2), over a TBSCertificate, with an empty context. */
  sign: (tbs: Uint8Array) => Promise<Uint8Array>;
  /** The same at once, where the algorithm allows it: ML-DSA alone (used by /tls for a CertificateVerify). */
  signNow?: (message: Uint8Array) => Uint8Array;
  /** As in SubjectKey, for a key whose AlgorithmIdentifier is not its signatures' (CI's ECDSA certificate keys). */
  spkiAlgorithm?: Uint8Array;
}

export interface MlDsaParty extends Party {
  signNow: (message: Uint8Array) => Uint8Array;
}

export interface Chain {
  root: Party & { der: Uint8Array; cert: Certificate };
  leaf: Party & { der: Uint8Array; cert: Certificate };
  madeAt: Date;
}

/** A Name of two RDNs: the lab's organizationName, then `commonName`. */
export function name(commonName: string): Uint8Array {
  return seq(
    set(seq(oid(OID.organizationName), utf8String("PQC-QKD Hybrid PoC lab"))),
    set(seq(oid(OID.commonName), utf8String(commonName))),
  );
}

/** RFC 7093 section 2, method 1. */
export function keyIdentifier(publicKey: Uint8Array): Uint8Array {
  return sha256(publicKey).subarray(0, 20);
}

export function mlDsaParty(setName: SetName, commonName: string, random: (n: number) => Uint8Array): MlDsaParty {
  const s = setByName(setName);
  const { publicKey, secretKey } = s.impl.keygen(random(32));
  const signNow = (tbs: Uint8Array) => s.impl.sign(tbs, secretKey);
  return { alg: algorithm(setName), publicKey, name: name(commonName), keyId: keyIdentifier(publicKey),
    signNow, sign: async (tbs) => signNow(tbs) };
}

/** A key holder of `algName` (any of `ALGORITHMS`) named `commonName`, its keys made from `random` (RSA ones by WebCrypto). */
export async function party(algName: string, commonName: string, random: (n: number) => Uint8Array): Promise<Party> {
  const alg = algorithm(algName);
  if (alg.kind === "ml-dsa") return mlDsaParty(alg.name, commonName, random);
  const { publicKey, priv } = await generateComposite(alg.composite, random);
  return { alg, publicKey, name: name(commonName), keyId: keyIdentifier(publicKey), sign: (tbs) => signComposite(priv, tbs) };
}

export function keyUsageExt(bits: number[]): Uint8Array {
  const last = Math.max(...bits);
  const v = new Uint8Array(2 + (last >> 3));
  v[0] = 7 - (last & 7);
  for (const b of bits) v[1 + (b >> 3)] |= 0x80 >> (b & 7);
  return seq(oid(OID.keyUsage), boolean(true), octetString(tlv(TAG.BIT_STRING, v)));
}

export function serial(random: (n: number) => Uint8Array): bigint {
  const b = random(16);
  b[0] = (b[0] & 0x7f) | 0x01; // positive and non-zero, as RFC 5280 section 4.1.2 asks of serialNumber
  return BigInt(`0x${hex(b)}`);
}

/**
 * What a certificate says of its subject: its name, its key's algorithm, the key and the
 * key's identifier. A Party is one; so is an ML-KEM key, which cannot sign and so is no
 * Party (RFC 9935).
 */
export interface SubjectKey {
  alg: { oid: string };
  publicKey: Uint8Array;
  name: Uint8Array;
  keyId: Uint8Array;
  /**
   * The SubjectPublicKeyInfo's whole AlgorithmIdentifier, in DER, when it has parameters: an ECDSA key's names its
   * curve (RFC 5480 section 2.1.1). Without it the identifier is `alg.oid` alone.
   */
  spkiAlgorithm?: Uint8Array;
}

/** What a certificate needs of its issuer; a Party is one, and so is a plain ECDSA CA (alternateCerts.ts). */
export type Issuer = SubjectKey & Pick<Party, "sign">;

export interface IssueOptions {
  subject: SubjectKey;
  issuer: Issuer;
  notBefore: Date;
  notAfter: Date;
  ca: boolean;
  usages: number[];
  random: (n: number) => Uint8Array;
  /** Extensions after the key identifiers, as DER Extensions: a subjectAltName an end entity asked for, say. */
  extensions?: Uint8Array[];
}

/**
 * A subjectAltName extension of dNSNames (RFC 5280 section 4.2.1, subject alternative name): each name a GeneralName
 * dNSName [2], an IA5String, its tag implicit. Not critical when the subject names the entity too; `critical` for a
 * certificate whose subject is empty, where the same section says the issuing CA MUST mark it critical.
 */
export function subjectAltNameExt(dnsNames: readonly string[], critical = false): Uint8Array {
  if (!dnsNames.length) throw new Error("a subjectAltName holds at least one name");
  return seq(oid(OID.subjectAltName), ...(critical ? [boolean(true)] : []),
    octetString(seq(...dnsNames.map((n) => tlv(0x82, new TextEncoder().encode(n))))));
}

/** The TBSCertificate of a v3 certificate for `subject`, naming `issuer`'s algorithm, without parameters. */
function tbsCertificate(o: IssueOptions): Uint8Array {
  const extensions = [
    seq(oid(OID.basicConstraints), boolean(true), octetString(o.ca ? seq(boolean(true)) : seq())),
    keyUsageExt(o.usages),
    seq(oid(OID.subjectKeyIdentifier), octetString(octetString(o.subject.keyId))),
  ];
  if (o.issuer !== o.subject) {
    extensions.push(seq(oid(OID.authorityKeyIdentifier), octetString(seq(context(0, o.issuer.keyId, false)))));
  }
  extensions.push(...(o.extensions ?? []));
  return seq(
    context(0, integer(2)),
    integer(serial(o.random)),
    seq(oid(o.issuer.alg.oid)),
    o.issuer.name,
    seq(time(o.notBefore), time(o.notAfter)),
    o.subject.name,
    seq(o.subject.spkiAlgorithm ?? seq(oid(o.subject.alg.oid)), bitString(o.subject.publicKey)),
    context(3, seq(...extensions)),
  );
}

function signed(tbs: Uint8Array, issuer: Issuer, signature: Uint8Array): Uint8Array {
  return seq(tbs, seq(oid(issuer.alg.oid)), bitString(signature));
}

/** One v3 certificate for `subject`, signed by `issuer`. */
export async function issue(o: IssueOptions): Promise<Uint8Array> {
  const tbs = tbsCertificate(o);
  return signed(tbs, o.issuer, await o.issuer.sign(tbs));
}

/** The same at once, from an issuer of ML-DSA alone. */
export function issueNow(o: IssueOptions & { issuer: MlDsaParty }): Uint8Array {
  const tbs = tbsCertificate(o);
  return signed(tbs, o.issuer, o.issuer.signNow(tbs));
}

const browserRandom = (n: number) => crypto.getRandomValues(new Uint8Array(n));

interface Plan {
  root: Party;
  leaf: Party;
  madeAt: Date;
  rootTbs: Uint8Array;
  leafTbs: Uint8Array;
}

/** The two TBSCertificates: a root for a year and an end entity for thirty days, both from a minute ago. */
function plan(root: Party, leaf: Party, at: Date, random: (n: number) => Uint8Array): Plan {
  const madeAt = new Date(Math.floor(at.getTime() / 1000) * 1000);
  const notBefore = new Date(madeAt.getTime() - 60_000);
  const rootTbs = tbsCertificate({ subject: root, issuer: root, notBefore, notAfter: new Date(madeAt.getTime() + 365 * DAY_MS),
    ca: true, usages: [KU.keyCertSign, KU.cRLSign], random });
  const leafTbs = tbsCertificate({ subject: leaf, issuer: root, notBefore, notAfter: new Date(madeAt.getTime() + 30 * DAY_MS),
    ca: false, usages: [KU.digitalSignature], random });
  return { root, leaf, madeAt, rootTbs, leafTbs };
}

function finish(p: Plan, rootSignature: Uint8Array, leafSignature: Uint8Array): Chain {
  const rootDer = signed(p.rootTbs, p.root, rootSignature);
  const leafDer = signed(p.leafTbs, p.root, leafSignature);
  return {
    root: { ...p.root, der: rootDer, cert: readCertificate(rootDer) },
    leaf: { ...p.leaf, der: leafDer, cert: readCertificate(leafDer) },
    madeAt: p.madeAt,
  };
}

/** A root of `rootAlg` and an end-entity certificate of `leafAlg` it signs, each any of `ALGORITHMS`. */
export async function makeChain(rootAlg: string, leafAlg: string, at = new Date(), random = browserRandom): Promise<Chain> {
  const root = await party(rootAlg, ROOT_CN, random);
  const leaf = await party(leafAlg, LEAF_CN, random);
  const p = plan(root, leaf, at, random);
  return finish(p, await root.sign(p.rootTbs), await root.sign(p.leafTbs));
}

/** The same for ML-DSA alone, at once: what the page shows before it can wait for anything. */
export function makeMlDsaChain(rootSet: SetName, leafSet: SetName, at = new Date(), random = browserRandom): Chain {
  const root = mlDsaParty(rootSet, ROOT_CN, random);
  const leaf = mlDsaParty(leafSet, LEAF_CN, random);
  const p = plan(root, leaf, at, random);
  return finish(p, root.signNow(p.rootTbs), root.signNow(p.leafTbs));
}

function extension(cert: Certificate, id: string): Uint8Array | undefined {
  return cert.extensions.find((e) => e.oid === id)?.value;
}

/** The keyIdentifier of an AuthorityKeyIdentifier, or of a SubjectKeyIdentifier. */
export function authorityKeyId(cert: Certificate): Uint8Array | undefined {
  const v = extension(cert, OID.authorityKeyIdentifier);
  return v ? decode(v).children.find((c) => c.tag === 0x80)?.value : undefined;
}

export function subjectKeyId(cert: Certificate): Uint8Array | undefined {
  const v = extension(cert, OID.subjectKeyIdentifier);
  return v ? expect(decode(v), TAG.OCTET_STRING, "SubjectKeyIdentifier").value : undefined;
}

export interface CertReport {
  which: "root" | "end entity";
  checks: CertCheck[];
}

/**
 * The root, checked with its own key, and `leaf`, checked with `issuerKey` (the
 * root's, unless a page swaps it), both at `at`. `issuerTrad` names the issuer key's
 * algorithm when it is a plain traditional one (a composite root's traditional part).
 */
export function checkChain(root: Certificate, leaf: Certificate, at: Date, issuerKey = root.publicKey,
  issuerTrad?: Trad): CertReport[] {
  const add = (checks: CertCheck[], n: string, ok: boolean, detail: string) => checks.push({ name: n, ok, detail });
  const rootChecks = checkCertificate(root, root.publicKey, at);
  const selfIssued = equalBytes(root.issuer.raw, root.subject.raw);
  add(rootChecks, "issuer is its own subject", selfIssued, selfIssued ? "self-issued: issuer and subject are the same bytes"
    : "the issuer name is not its own subject name");
  const bc = basicConstraints(root);
  add(rootChecks, "is a CA", bc?.cA === true, bc ? `basicConstraints cA ${bc.cA ? "TRUE" : "FALSE"}` : "no basicConstraints");
  rootChecks.push(maySignCertificates(root, ""));

  const leafChecks = checkCertificate(leaf, issuerKey, at, issuerTrad);
  const named = equalBytes(leaf.issuer.raw, root.subject.raw);
  add(leafChecks, "issuer is the root's subject", named, named ? "the issuer name equals the root's subject, byte for byte"
    : "the issuer name is not the root's subject");
  // Checked with the root's own key, the identifier must be the root's subjectKeyIdentifier, by whichever method the
  // root's issuer made it (RFC 5280 section 4.2.1: this page uses RFC 7093's SHA-256, OpenSSL RFC 5280's SHA-1).
  // Checked with any other key, it must be that key's identifier by one of the two methods, which it never is.
  const aki = authorityKeyId(leaf);
  const rootSki = subjectKeyId(root);
  const ownKey = equalBytes(issuerKey, root.publicKey) && !!rootSki;
  const wants = ownKey ? [rootSki!] : [keyIdentifier(issuerKey), sha1(issuerKey)];
  const linked = !!aki && wants.some((w) => equalBytes(aki, w));
  add(leafChecks, "authority key identifier is the issuer key's", linked,
    !aki ? "no authorityKeyIdentifier"
      : !linked ? "authorityKeyIdentifier is not the identifier of the key it was checked with"
        : ownKey ? "authorityKeyIdentifier equals the root's subjectKeyIdentifier (RFC 5280 section 4.2.1)"
          : "authorityKeyIdentifier is the identifier of the key it was checked with");
  const leafBc = basicConstraints(leaf);
  add(leafChecks, "is not a CA", leafBc?.cA !== true, leafBc ? `basicConstraints cA ${leafBc.cA ? "TRUE" : "FALSE"}` : "no basicConstraints");
  return [{ which: "root", checks: rootChecks }, { which: "end entity", checks: leafChecks }];
}

// --- Breaking it -------------------------------------------------------------------------

const SAME = "signature algorithm is the same inside and outside";
const LENGTH = "signature has its parameter set's length";
const SIGNATURE = "signature verifies over the TBSCertificate";
const ML_PART = "ML-DSA part verifies over M'";
const TRAD_PART = "traditional part verifies over M'";
const AKI = "authority key identifier is the issuer key's";
const USAGE: Record<Kind, string> = {
  "ml-dsa": "key usage allowed for an ML-DSA key",
  composite: "key usage allowed for a composite ML-DSA key",
};

/**
 * Each way the page breaks the end entity, and the checks it is expected to fail,
 * given whether the root (which signed it) and the end entity are ML-DSA alone or
 * composites. `compositeRoot` marks the three that only a composite signature has.
 */
export const TAMPERS = [
  { id: "tbs", label: "Change one byte of the end entity's TBSCertificate", compositeRoot: false,
    expect: (root: Kind) => (root === "composite" ? [ML_PART, TRAD_PART] : [SIGNATURE]) },
  { id: "signature", label: "Change one byte of its ML-DSA signature", compositeRoot: false,
    expect: (root: Kind) => (root === "composite" ? [ML_PART] : [SIGNATURE]) },
  { id: "traditional", label: "Change one byte of its traditional signature", compositeRoot: true,
    expect: () => [TRAD_PART] },
  { id: "mix", label: "Swap in the ML-DSA part of the root's own signature", compositeRoot: false,
    expect: (root: Kind) => (root === "composite" ? [ML_PART] : [SIGNATURE]) },
  { id: "strip-ml-dsa", label: "Strip it to its ML-DSA part and check it as plain ML-DSA", compositeRoot: true,
    expect: () => [SAME, SIGNATURE, AKI] },
  { id: "strip-traditional", label: "Strip it to its traditional part and check it as a plain signature", compositeRoot: true,
    expect: () => [SAME, SIGNATURE, AKI] },
  { id: "other-key", label: "Check it with another root's key", compositeRoot: false,
    expect: (root: Kind) => (root === "composite" ? [ML_PART, TRAD_PART, AKI] : [SIGNATURE, AKI]) },
  { id: "expired", label: "Check it a day after it expires", compositeRoot: false,
    expect: () => ["valid at the time asked"] },
  { id: "algorithm", label: "Swap its outer signature algorithm", compositeRoot: false,
    expect: (root: Kind) => (root === "composite" ? [SAME, ML_PART, TRAD_PART] : [SAME, LENGTH, SIGNATURE]) },
  { id: "usage", label: "Reissue it with keyEncipherment", compositeRoot: false,
    expect: (_root: Kind, leaf: Kind) => [USAGE[leaf]] },
] as const;
export type TamperId = (typeof TAMPERS)[number]["id"];

/** What `id` is expected to fail on `chain`, or null where it does not apply (a composite-only way on ML-DSA). */
export function expectedToFail(chain: Chain, id: TamperId): string[] | null {
  const t = TAMPERS.find((x) => x.id === id)!;
  if (t.compositeRoot && chain.root.alg.kind !== "composite") return null;
  return [...t.expect(chain.root.alg.kind, chain.leaf.alg.kind)];
}

export interface Tampered {
  leaf: Certificate;
  issuerKey: Uint8Array;
  /** The algorithm of `issuerKey` when it is a composite root's traditional part alone. */
  issuerTrad?: Trad;
  at: Date;
  what: string;
}

/** The chain's checks with its end entity broken as `t` has it: its certificate, key, key algorithm and time. */
export function checkBroken(chain: Chain, t: Tampered): CertReport[] {
  return checkChain(chain.root.cert, t.leaf, t.at, t.issuerKey, t.issuerTrad);
}

/** The end-entity certificate, or the inputs it is checked with, changed one way. */
export async function tamper(chain: Chain, id: TamperId, random = browserRandom): Promise<Tampered> {
  const at = new Date(chain.madeAt.getTime() + DAY_MS);
  const leafDer = chain.leaf.der.slice();
  const cert = chain.leaf.cert;
  const root = chain.root.alg;
  const rootKey = chain.root.publicKey;
  // The signature value is the certificate's last element, so it ends its DER.
  const signatureAt = leafDer.length - cert.signature.length;
  if (expectedToFail(chain, id) === null) throw new Error(`${id} needs a composite root, and this one is ${root.name}`);
  switch (id) {
    case "tbs": {
      // The end entity's commonName appears once, in its subject (its issuer is the root's name).
      leafDer[indexOf(leafDer, new TextEncoder().encode("Lab end entity"))] ^= 0x01;
      return { leaf: readCertificate(leafDer), issuerKey: rootKey, at, what: "one bit of the subject's commonName" };
    }
    case "signature":
      leafDer[signatureAt + 10] ^= 0x01;
      return { leaf: readCertificate(leafDer), issuerKey: rootKey, at,
        what: root.kind === "composite" ? `one bit of its ${root.set.name} part` : "one bit of the signature value" };
    case "traditional": {
      const c = root.kind === "composite" ? root.composite : undefined;
      leafDer[leafDer.length - 3] ^= 0x01;
      return { leaf: readCertificate(leafDer), issuerKey: rootKey, at, what: `one bit of its ${c ? traditionalName(c.trad) : ""} part` };
    }
    case "mix": {
      // A genuine ML-DSA part, by the same key, but made over the root's own TBSCertificate.
      leafDer.set(chain.root.cert.signature.subarray(0, root.set.sigBytes), signatureAt);
      return { leaf: readCertificate(leafDer), issuerKey: rootKey, at,
        what: `its first ${root.set.sigBytes} bytes of signature (its ${root.set.name} ${root.kind === "composite" ? "part" : "signature"}) `
          + "taken from the root's own signature, made by the same key over another TBSCertificate" };
    }
    case "strip-ml-dsa": {
      // RFC 10073 section 9.2.3: the ML-DSA part was made over M' with the Label as its context, so it does not
      // verify as ML-DSA over the TBSCertificate, and the TBSCertificate still names the composite.
      const stripped = seq(cert.tbs, seq(oid(root.set.oid)), bitString(cert.signature.subarray(0, root.set.sigBytes)));
      return { leaf: readCertificate(stripped), issuerKey: rootKey.subarray(0, root.set.pkBytes), at,
        what: `the signature cut to its ${root.set.sigBytes}-byte ${root.set.name} part, labelled ${root.set.name}, `
          + `and checked with the root's ${root.set.name} key alone` };
    }
    case "strip-traditional": {
      // The same section: the traditional part was made over M', so it does not verify over the TBSCertificate.
      const c = (root as Extract<LabAlg, { kind: "composite" }>).composite;
      const stripped = seq(cert.tbs, traditionalAlgorithmIdentifier(c.trad), bitString(cert.signature.subarray(root.set.sigBytes)));
      return { leaf: readCertificate(stripped), issuerKey: rootKey.subarray(root.set.pkBytes), issuerTrad: c.trad, at,
        what: `the signature cut to its ${traditionalName(c.trad)} part, labelled as that algorithm alone, `
          + "and checked with the root's traditional key alone" };
    }
    case "other-key": {
      const other = await party(root.name, ROOT_CN, random);
      return { leaf: cert, issuerKey: other.publicKey, at, what: `a fresh ${root.name} key in place of the root's` };
    }
    case "expired":
      return { leaf: cert, issuerKey: rootKey, at: new Date(cert.notAfter.getTime() + DAY_MS),
        what: `the time ${new Date(cert.notAfter.getTime() + DAY_MS).toISOString()}` };
    case "algorithm": {
      // Another ML-DSA set, whose signatures are another length; or another composite with the same ML-DSA set,
      // whose Label differs.
      const other = root.kind === "composite"
        ? ALGORITHMS.find((a) => a.kind === "composite" && a.set.oid === root.set.oid && a.oid !== root.oid)!
        : ALGORITHMS.find((a) => a.kind === "ml-dsa" && a.set.sigBytes !== root.set.sigBytes)!;
      const swapped = seq(cert.tbs, seq(oid(other.oid)), bitString(cert.signature));
      return { leaf: readCertificate(swapped), issuerKey: rootKey, at,
        what: `signatureAlgorithm ${other.name} while the TBSCertificate still says ${root.name}` };
    }
    case "usage": {
      const reissued = await issue({ subject: chain.leaf, issuer: chain.root, notBefore: cert.notBefore,
        notAfter: cert.notAfter, ca: false, usages: [KU.digitalSignature, KU.keyEncipherment], random });
      return { leaf: readCertificate(reissued), issuerKey: rootKey, at,
        what: "keyUsage digitalSignature and keyEncipherment, signed by the root" };
    }
  }
}

function indexOf(hay: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  throw new Error("not found");
}

// --- The ASN.1 tree ----------------------------------------------------------------------

const UNIVERSAL: Record<number, string> = {
  [TAG.BOOLEAN]: "BOOLEAN", [TAG.INTEGER]: "INTEGER", [TAG.BIT_STRING]: "BIT STRING", [TAG.OCTET_STRING]: "OCTET STRING",
  [TAG.NULL]: "NULL", [TAG.OID]: "OBJECT IDENTIFIER", [TAG.UTF8String]: "UTF8String",
  [TAG.PrintableString]: "PrintableString", [TAG.IA5String]: "IA5String", [TAG.UTCTime]: "UTCTime",
  [TAG.GeneralizedTime]: "GeneralizedTime", [TAG.SEQUENCE]: "SEQUENCE", [TAG.SET]: "SET",
};

export const OID_NAMES: Record<string, string> = {
  ...Object.fromEntries(Object.values(ML_DSA).map((s) => [s.oid, `id-ml-dsa-${s.name.slice(-2)}`])),
  ...Object.fromEntries(COMPOSITES.map((c) => [c.oid, c.name])),
  ...Object.fromEntries(Object.entries(OID).map(([k, v]) => [v, k])),
};

export interface Asn1Row {
  depth: number;
  /** Where the element starts, in bytes from the start of the certificate. */
  offset: number;
  /** Its identifier and length octets, and its contents. */
  header: number;
  length: number;
  tag: string;
  value: string;
}

function preview(b: Uint8Array): string {
  return `${b.length} bytes: ${hex(b.subarray(0, 12))}${b.length > 12 ? "…" : ""}`;
}

function describe(n: DerNode): string {
  switch (n.tag) {
    case TAG.OID: {
      const o = readOid(n);
      return OID_NAMES[o] ? `${o} (${OID_NAMES[o]})` : o;
    }
    case TAG.INTEGER:
      return n.value.length <= 8 ? readInteger(n).toString() : `0x${hex(n.value)}`;
    case TAG.BOOLEAN:
      return readBoolean(n) ? "TRUE" : "FALSE";
    case TAG.UTCTime: case TAG.GeneralizedTime:
      return readTime(n).toISOString();
    case TAG.UTF8String: case TAG.PrintableString: case TAG.IA5String:
      return JSON.stringify(new TextDecoder().decode(n.value));
    case TAG.BIT_STRING:
      return n.value.length ? `${n.value[0]} unused bits, ${preview(n.value.subarray(1))}` : "empty";
    case TAG.NULL:
      return "";
    default:
      return n.constructed ? `${n.children.length} element${n.children.length === 1 ? "" : "s"}` : preview(n.value);
  }
}

/** One row per element, depth first, as a certificate's tree is read. */
export function asn1Rows(der: Uint8Array): Asn1Row[] {
  const top = decode(der);
  const rows: Asn1Row[] = [];
  const walk = (n: DerNode, depth: number) => {
    const tag = n.cls === 2 ? `[${n.number}]` : UNIVERSAL[n.tag] ?? `tag 0x${n.tag.toString(16)}`;
    rows.push({ depth, offset: n.raw.byteOffset - top.raw.byteOffset, header: n.raw.length - n.value.length,
      length: n.value.length, tag, value: describe(n) });
    n.children.forEach((c) => walk(c, depth + 1));
  };
  walk(top, 0);
  return rows;
}
