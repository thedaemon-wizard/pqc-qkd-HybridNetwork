/**
 * A SignedData (RFC 5652 section 5) with one Composite ML-DSA signer, as RFC 10082 profiles it.
 *
 * - The digest algorithm the CMS uses is the composite's own pre-hash (RFC 10082 section 3.1, Table 1):
 *   id-sha256, id-sha512, or id-shake256 with a 64-byte output, its parameters absent (section 3.4).
 *   SignedData.digestAlgorithms SHOULD list it (section 3.2); SignerInfo.digestAlgorithm MUST be it
 *   (section 3.4), and with signed attributes the message-digest attribute is computed with it too (RFC 8933).
 * - The signature algorithm is the composite's OID, parameters absent (section 2 and section 3.4).
 * - With signed attributes the signature is over the DER of the SignedAttrs as an explicit SET OF (RFC 5652
 *   section 5.4), which MUST include content-type and message-digest (section 3.3) and SHOULD include
 *   CMSAlgorithmProtection against algorithm substitution (section 5, RFC 6211): the page includes it, and a
 *   verifier that finds it fails the signature unless it names the SignerInfo's two algorithms (RFC 6211
 *   section 3.1). Without signed attributes the signature is over the eContent's octets. Composite-ML-DSA.Sign does its own pre-hash of that input (RFC 10073 section 3.2), and the
 *   context string is empty (section 3.3).
 *
 * The signer is named by issuerAndSerialNumber, SignedData and SignerInfo both version 1, or by its certificate's
 * subjectKeyIdentifier, both version 3 (RFC 5652 sections 5.1 and 5.3). Checklist rows 4.4f.21 to 4.4f.23.
 */
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { setOf } from "./cms";
import {
  COMPOSITE_BY_OID, signComposite, verifyComposite, type CompositeAlg, type CompositePrivate, type CompositeVerdict,
} from "./composite";
import {
  concat, context, decode, equalBytes, expect, integer, octetString, oid, readInteger, readOid, readTime, seq, TAG, time, tlv,
  type DerNode,
} from "./der";
import { CMS_ATTR_OID, CMS_OID, OID, TRAD_OID } from "./oids";
import { type CertCheck, type Certificate } from "./x509";

/** The CMS digest of a composite: RFC 10082 Table 1, read from the composite's own pre-hash. */
export interface CmsDigest {
  oid: string;
  name: "SHA-256" | "SHA-512" | "SHAKE256";
  digest: (m: Uint8Array) => Uint8Array;
}

const DIGESTS: Record<CompositeAlg["ph"], CmsDigest> = {
  SHA256: { oid: TRAD_OID.sha256, name: "SHA-256", digest: (m) => sha256(m) },
  SHA512: { oid: TRAD_OID.sha512, name: "SHA-512", digest: (m) => sha512(m) },
  "SHAKE256/64": { oid: TRAD_OID.shake256, name: "SHAKE256", digest: (m) => shake256(m, { dkLen: 64 }) },
};

export const cmsDigestOf = (alg: CompositeAlg): CmsDigest => DIGESTS[alg.ph];

const DIGEST_BY_OID: Record<string, CmsDigest> = Object.fromEntries(Object.values(DIGESTS).map((d) => [d.oid, d]));

/** What can be made differently from RFC 10082, for the page's break buttons and the tests. */
export interface SignedDataOptions {
  /** Signed attributes (RFC 10082 prefers them): content-type and message-digest, and signing-time if given. */
  signedAttributes?: { signingTime?: Date } | false;
  /** Carry the signer's certificate in SignedData.certificates. */
  includeCertificate?: boolean;
  /** Leave the digest out of SignedData.digestAlgorithms (section 3.2 says it SHOULD be there). */
  omitFromDigestAlgorithms?: boolean;
  /** Name another digest in SignerInfo.digestAlgorithm, and compute the message digest with it (section 3.4 says MUST NOT). */
  digestAlgorithm?: CmsDigest;
  /** Give the AlgorithmIdentifiers NULL parameters (sections 2 and 3.4 say they MUST be absent). */
  nullParameters?: boolean;
  /** Leave the message-digest attribute out (section 3.3 says it MUST be there). */
  omitMessageDigest?: boolean;
  /** Name the signer by its certificate's subjectKeyIdentifier instead of issuerAndSerialNumber (RFC 5652 section 5.3). */
  sid?: "issuerAndSerialNumber" | "subjectKeyIdentifier";
  /** Leave the CMSAlgorithmProtection attribute out (RFC 10082 section 5 says it SHOULD be there). */
  omitAlgorithmProtection?: boolean;
  /** Name another signature algorithm in CMSAlgorithmProtection than the SignerInfo's: the substitution it exists to catch. */
  protectionSignatureAlgorithm?: string;
}

/** Who signs: a composite and Composite-ML-DSA.Sign with its private key (the context string is the signer's). */
export interface CompositeSigner {
  alg: CompositeAlg;
  sign: (m: Uint8Array) => Promise<Uint8Array>;
}

/** A signer over a private key; RFC 10082 section 3.3 sets the context string to the empty string, the default here. */
export const signerOf = (priv: CompositePrivate, ctx: Uint8Array = new Uint8Array()): CompositeSigner =>
  ({ alg: priv.alg, sign: (m) => signComposite(priv, m, ctx) });

const algorithmId = (dotted: string, nullParameters = false) =>
  nullParameters ? seq(oid(dotted), tlv(TAG.NULL, new Uint8Array())) : seq(oid(dotted));

const attribute = (type: string, value: Uint8Array) => seq(oid(type), setOf([value]));

/** The signer's certificate as issuerAndSerialNumber (RFC 5652 section 10.2.4). */
const issuerAndSerialNumber = (cert: Certificate) => seq(cert.issuer.raw, integer(cert.serial));

/** The certificate's subjectKeyIdentifier extension (RFC 5280 section 4.2.1, its subject key identifier), if it has one. */
function subjectKeyIdOf(cert: Certificate): Uint8Array | undefined {
  const e = cert.extensions.find((x) => x.oid === OID.subjectKeyIdentifier);
  return e ? expect(decode(e.value), TAG.OCTET_STRING, "SubjectKeyIdentifier").value : undefined;
}

/** A ContentInfo holding a SignedData over `content` (id-data), signed by `signer` whose certificate is `cert`. */
export async function compositeSignedData(signer: CompositeSigner, cert: Certificate, content: Uint8Array,
  opts: SignedDataOptions = {}): Promise<Uint8Array> {
  const own = cmsDigestOf(signer.alg);
  const used = opts.digestAlgorithm ?? own;
  const nullParams = opts.nullParameters ?? false;
  const signed = opts.signedAttributes === false ? null : (opts.signedAttributes ?? {});
  let signedAttrsSet: Uint8Array | null = null;
  if (signed) {
    const attrs = [attribute(CMS_ATTR_OID.contentType, oid(CMS_OID.data))];
    if (signed.signingTime) attrs.push(attribute(CMS_ATTR_OID.signingTime, time(signed.signingTime)));
    if (!opts.omitMessageDigest) attrs.push(attribute(CMS_ATTR_OID.messageDigest, octetString(used.digest(content))));
    if (!opts.omitAlgorithmProtection) {
      // CMSAlgorithmProtection ::= SEQUENCE { digestAlgorithm, signatureAlgorithm [1] IMPLICIT, ... } (RFC 6211 section 2)
      const sigId = algorithmId(opts.protectionSignatureAlgorithm ?? signer.alg.oid, nullParams);
      attrs.push(attribute(CMS_ATTR_OID.cmsAlgorithmProtection,
        seq(algorithmId(used.oid, nullParams), tlv(0xa1, sigId.subarray(headerLength(sigId))))));
    }
    signedAttrsSet = setOf(attrs);
  }
  const toSign = signedAttrsSet ?? content;
  const signature = await signer.sign(toSign);
  const bySki = opts.sid === "subjectKeyIdentifier";
  const ski = bySki ? subjectKeyIdOf(cert) : undefined;
  if (bySki && !ski) throw new Error("the certificate has no subjectKeyIdentifier to name the signer by");
  const signerInfo = seq(
    integer(bySki ? 3 : 1),
    ski ? tlv(0x80, ski) : issuerAndSerialNumber(cert),
    algorithmId(used.oid, nullParams),
    ...(signedAttrsSet ? [tlv(0xa0, signedAttrsSet.subarray(headerLength(signedAttrsSet)))] : []),
    algorithmId(signer.alg.oid, nullParams),
    octetString(signature),
  );
  const signedData = seq(
    integer(bySki ? 3 : 1),
    setOf(opts.omitFromDigestAlgorithms ? [] : [algorithmId(used.oid, nullParams)]),
    seq(oid(CMS_OID.data), context(0, octetString(content))),
    ...(opts.includeCertificate ? [tlv(0xa0, cert.raw)] : []),
    setOf([signerInfo]),
  );
  return seq(oid(CMS_OID.signedData), context(0, signedData));
}

/** The number of identifier and length octets in front of a DER element's contents. */
function headerLength(der: Uint8Array): number {
  const first = der[1];
  return first < 0x80 ? 2 : 2 + (first & 0x7f);
}

/** What a verifier found, check by check, and the content when the signature verified. */
export interface SignedDataReport {
  checks: CertCheck[];
  /** SHOULD-level findings: they do not fail the verification. */
  notes: string[];
  ok: boolean;
  alg?: CompositeAlg;
  verdict?: CompositeVerdict;
  content?: Uint8Array;
  signingTime?: Date;
}

const check = (name: string, ok: boolean, detail: string): CertCheck => ({ name, ok, detail });

/** An AlgorithmIdentifier's OID, and whether its parameters are absent. */
function readAlgorithm(node: DerNode, what: string): { oid: string; absent: boolean } {
  const parts = expect(node, TAG.SEQUENCE, what).children;
  return { oid: readOid(parts[0]), absent: parts.length === 1 };
}

/** Verify a ContentInfo holding a SignedData with one Composite ML-DSA signer, against the signer's certificate. */
export function verifyCompositeSignedData(der: Uint8Array, cert: Certificate): SignedDataReport {
  const checks: CertCheck[] = [];
  const notes: string[] = [];
  const done = (extra: Partial<SignedDataReport> = {}): SignedDataReport =>
    ({ checks, notes, ok: checks.length > 0 && checks.every((c) => c.ok), ...extra });
  let sd: DerNode[];
  try {
    const ci = expect(decode(der), TAG.SEQUENCE, "ContentInfo").children;
    const type = readOid(ci[0]);
    checks.push(check("a ContentInfo holding a SignedData", type === CMS_OID.signedData,
      type === CMS_OID.signedData ? "contentType id-signedData (RFC 5652 section 5.1)" : `contentType ${type}, not id-signedData`));
    if (type !== CMS_OID.signedData) return done();
    sd = expect(ci[1].children[0], TAG.SEQUENCE, "SignedData").children;
  } catch (e) {
    checks.push(check("a ContentInfo holding a SignedData", false, `does not parse: ${(e as Error).message}`));
    return done();
  }
  const version = Number(readInteger(sd[0]));
  const digestAlgorithms = expect(sd[1], TAG.SET, "digestAlgorithms").children.map((a) => readAlgorithm(a, "digestAlgorithms"));
  const encap = expect(sd[2], TAG.SEQUENCE, "encapContentInfo").children;
  const eContentType = readOid(encap[0]);
  const content = encap[1] ? expect(encap[1].children[0], TAG.OCTET_STRING, "eContent").value : undefined;
  const infos = expect(sd[sd.length - 1], TAG.SET, "signerInfos").children;
  checks.push(check("one signer", infos.length === 1, `${infos.length} SignerInfo`));
  if (infos.length !== 1 || content === undefined) {
    if (content === undefined) checks.push(check("the content is carried", false, infos.length
      ? "a detached signature: no eContent to check here" : "no eContent, and no SignerInfo to sign one"));
    return done();
  }
  const si = expect(infos[0], TAG.SEQUENCE, "SignerInfo").children;
  const siVersion = Number(readInteger(si[0]));
  const sid = si[1];
  const sidKind = sid.tag === TAG.SEQUENCE ? "issuerAndSerialNumber" : sid.tag === 0x80 ? "subjectKeyIdentifier" : "an unknown form";
  // RFC 5652 section 5.3: SignerInfo version 1 with issuerAndSerialNumber, 3 with subjectKeyIdentifier; section 5.1:
  // SignedData version 3 if any SignerInfo is version 3 or the content is not id-data, else 1 (no attribute
  // certificates or other formats here).
  const wantSi = sidKind === "subjectKeyIdentifier" ? 3 : 1;
  const wantSd = wantSi === 3 || eContentType !== CMS_OID.data ? 3 : 1;
  checks.push(check("the versions are the ones RFC 5652 sets", sidKind !== "an unknown form" && version === wantSd && siVersion === wantSi,
    `SignedData version ${version}, SignerInfo version ${siVersion}, sid ${sidKind}` +
    ` (RFC 5652 sections 5.1 and 5.3: ${wantSd} and ${wantSi} for this sid and content type)`));
  const ski = subjectKeyIdOf(cert);
  const namesThisCertificate = sidKind === "issuerAndSerialNumber"
    ? equalBytes(sid.children[0].raw, cert.issuer.raw) && readInteger(sid.children[1]) === cert.serial
    : sidKind === "subjectKeyIdentifier" && !!ski && equalBytes(sid.value, ski);
  checks.push(check("the signer is this certificate", namesThisCertificate,
    namesThisCertificate ? `${sidKind} matches the certificate's ${sidKind === "issuerAndSerialNumber" ? "issuer and serial number" : "subjectKeyIdentifier"}`
      : `${sidKind} does not name this certificate`));
  let i = 2;
  const digestAlgNode = si[i++];
  const digestAlg = readAlgorithm(digestAlgNode, "SignerInfo.digestAlgorithm");
  const signedAttrs = si[i]?.tag === 0xa0 ? si[i++] : undefined;
  const sigAlgNode = si[i++];
  const sigAlg = readAlgorithm(sigAlgNode, "SignerInfo.signatureAlgorithm");
  const signature = expect(si[i], TAG.OCTET_STRING, "signature").value;

  const alg = COMPOSITE_BY_OID[sigAlg.oid];
  checks.push(check("the signature algorithm is a Composite ML-DSA, parameters absent", !!alg && sigAlg.absent,
    !alg ? `${sigAlg.oid} is not one of RFC 10082 section 2's OIDs`
      : sigAlg.absent ? `${alg.name} (RFC 10082 section 2: parameters MUST be absent)` : `${alg.name} with parameters, which MUST be absent`));
  if (!alg) return done();
  checks.push(check("the certificate's key is the same composite", cert.spkiOid === alg.oid,
    cert.spkiOid === alg.oid ? `the certificate's key is ${alg.name}` : `the certificate's key is ${cert.spkiOid}, the signature ${alg.name}`));
  const own = cmsDigestOf(alg);
  const digestOk = digestAlg.oid === own.oid && digestAlg.absent;
  checks.push(check("SignerInfo.digestAlgorithm is the composite's pre-hash, parameters absent", digestOk,
    digestAlg.oid !== own.oid
      ? `${DIGEST_BY_OID[digestAlg.oid]?.name ?? digestAlg.oid}; RFC 10082 Table 1 has ${own.name} for ${alg.name} (section 3.4: MUST)`
      : digestAlg.absent ? `${own.name} (RFC 10082 Table 1)` : `${own.name} with parameters, which MUST be omitted (section 3.4)`));
  if (!digestAlgorithms.some((d) => d.oid === own.oid)) {
    notes.push(`SignedData.digestAlgorithms does not list ${own.name}; RFC 10082 section 3.2 says it SHOULD, for one-pass verifiers`);
  }
  const used = DIGEST_BY_OID[digestAlg.oid] ?? own;

  let toVerify = content;
  let signingTime: Date | undefined;
  if (signedAttrs) {
    const attrs = signedAttrs.children.map((a) => {
      const [t, values] = expect(a, TAG.SEQUENCE, "Attribute").children;
      return { type: readOid(t), values: expect(values, TAG.SET, "attrValues").children };
    });
    const ct = attrs.find((a) => a.type === CMS_ATTR_OID.contentType);
    const md = attrs.find((a) => a.type === CMS_ATTR_OID.messageDigest);
    const st = attrs.find((a) => a.type === CMS_ATTR_OID.signingTime);
    if (st?.values[0]) signingTime = readTime(st.values[0]);
    const ctOk = !!ct && ct.values.length === 1 && readOid(ct.values[0]) === eContentType;
    checks.push(check("the content-type attribute names the content", ctOk,
      !ct ? "no content-type attribute (RFC 10082 section 3.3: MUST)" : ctOk ? "equals eContentType (RFC 5652 section 5.3)"
        : "differs from eContentType"));
    const expected = used.digest(content);
    const mdOk = !!md && md.values.length === 1 && equalBytes(expect(md.values[0], TAG.OCTET_STRING, "messageDigest").value, expected);
    checks.push(check("the message-digest attribute is the content's digest", mdOk,
      !md ? "no message-digest attribute (RFC 10082 section 3.3: MUST)"
        : mdOk ? `${used.name} of the eContent's octets, recomputed` : `not the ${used.name} of the eContent's octets`));
    const aps = attrs.filter((a) => a.type === CMS_ATTR_OID.cmsAlgorithmProtection);
    if (!aps.length) {
      notes.push("no CMSAlgorithmProtection attribute: RFC 10082 section 5 says it SHOULD be included, against algorithm substitution (RFC 6211)");
    } else {
      // RFC 6211 section 2: one instance, one value; section 3.1: its digestAlgorithm and signatureAlgorithm the SignerInfo's,
      // or the signature fails. These algorithms have no parameters and no defaults, so the encodings are compared.
      let detail = "it must appear once, with one value (RFC 6211 section 2)";
      let ok = aps.length === 1 && aps[0].values.length === 1;
      if (ok) {
        const parts = expect(aps[0].values[0], TAG.SEQUENCE, "CMSAlgorithmProtection").children;
        const sigTagged = parts.find((p) => p.tag === 0xa1);
        const digestSame = equalBytes(parts[0].raw, digestAlgNode.raw);
        const sigSame = !!sigTagged && equalBytes(sigTagged.value, sigAlgNode.value);
        const mac = parts.some((p) => p.tag === 0xa2);
        ok = digestSame && sigSame && !mac;
        detail = ok ? "names the SignerInfo's digest and signature algorithms (RFC 6211 section 3.1)"
          : !digestSame ? "names another digest algorithm than the SignerInfo's: the signature fails (RFC 6211 section 3.1)"
            : !sigSame ? "names another signature algorithm than the SignerInfo's: the signature fails (RFC 6211 section 3.1)"
              : "carries a macAlgorithm, which a SignedData's must not";
      }
      checks.push(check("the CMSAlgorithmProtection attribute names the SignerInfo's algorithms", ok, detail));
    }
    // The signature covers the attributes as an explicit SET OF, not the [0] IMPLICIT that carries them (RFC 5652 section 5.4).
    toVerify = concat(Uint8Array.of(TAG.SET), signedAttrs.raw.subarray(1));
  } else {
    notes.push("no signed attributes: the signature is over the content itself (RFC 10082 section 3.3 prefers signed attributes)");
  }
  const verdict = verifyComposite(alg, cert.publicKey, toVerify, signature);
  checks.push(check("the composite signature verifies, both halves", verdict.ok,
    !verdict.splits ? "the key or the signature does not split into its ML-DSA and traditional parts"
      : `ML-DSA half ${verdict.mldsa ? "verifies" : "fails"}, ${alg.trad.kind} half ${verdict.traditional ? "verifies" : "fails"}` +
        ` (RFC 10073 section 3.3, context the empty string)`));
  return done({ alg, verdict, content, signingTime });
}

// --- Breaking a made SignedData one byte at a time (the page's buttons and the tests) ---------

/** The eContent OCTET STRING and the SignerInfo's signature of a ContentInfo, as nodes over the same bytes. */
function parts(der: Uint8Array): { content: DerNode; signature: DerNode } {
  const sd = decode(der).children[1].children[0].children;
  const si = sd[sd.length - 1].children[0].children;
  return { content: sd[2].children[1].children[0], signature: si[si.length - 1] };
}

const flipAt = (der: Uint8Array, at: number) => { const c = der.slice(); c[at] ^= 0x01; return c; };

/** The SignedData with one bit of its content's first byte changed. */
export function withContentChanged(der: Uint8Array): Uint8Array {
  const { content } = parts(der);
  return flipAt(der, content.value.byteOffset - der.byteOffset);
}

/**
 * The SignedData with one bit changed inside one half of its composite signature: the ML-DSA half comes first
 * (RFC 10073 section 4), the traditional half after it.
 */
export function withSignatureHalfChanged(der: Uint8Array, alg: CompositeAlg, half: "mldsa" | "traditional"): Uint8Array {
  const sig = parts(der).signature.value;
  const at = half === "mldsa" ? 10 : alg.mldsa.sigBytes + Math.floor((sig.length - alg.mldsa.sigBytes) / 2);
  return flipAt(der, sig.byteOffset - der.byteOffset + at);
}
