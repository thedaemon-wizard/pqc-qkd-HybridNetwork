/**
 * A three-tier CA as an organisation runs one, made in the browser: a self-signed
 * root, an intermediate (policy) CA with pathLenConstraint 1, an issuing CA with
 * pathLenConstraint 0, and an end entity. Each subject below the root asks its
 * issuer with a PKCS#10 request (csr.ts), signed with its own key; the issuer checks
 * the request, copies its subject and key, and decides the rest: the serial, the
 * validity (each inside its issuer's), basicConstraints, keyUsage and the key
 * identifiers (RFC 7093 method 1, as build.ts makes them).
 *
 * The path is then checked as RFC 5280 section 6.1 processes one, the self-signed
 * root being the trust anchor and the three certificates below it the path: each
 * certificate's own checks (x509.ts) with its issuer's key, the names chaining and
 * the key identifiers; and each CA certificate of the path, when it is prepared to
 * issue the next (section 6.1.4, steps (k) to (n)), being a CA, within the path
 * length the CAs above allow, and allowed to sign certificates. Validity inside the
 * issuer's is a CA practice, not a rule of RFC 5280, and is named as one. The issuing
 * CA then publishes a CRL (crl.ts), and the end entity's revocation is checked from it
 * as section 6.3.3 checks a complete CRL. Still not the whole algorithm: no policies, no
 * name constraints, and no CRLs from the root or the intermediate.
 */
import {
  authorityKeyId, keyIdentifier, keyUsageExt, KU, mlDsaParty, party, serial, subjectKeyId,
  type MlDsaParty, type Party, type SetName,
} from "./build";
import {
  checkRevocation, CRL_CHECK, CRL_LIFETIME_MS, crlCheckName, KEY_COMPROMISE, readCrl, signedCrl, SUPERSEDED, tbsCertList,
  type CertList, type CrlContent, type RevokedEntry,
} from "./crl";
import { checkRequest, makeRequest, makeRequestNow, readRequest } from "./csr";
import { bitString, boolean, context, equalBytes, integer, octetString, oid, seq, time } from "./der";
import { OID } from "./oids";
import { ecdsaKey } from "./traditional";
import { basicConstraints, checkCertificate, keyUsage, maySignCertificates, PROFILE_CHECK, readCertificate, type CertCheck, type Certificate } from "./x509";

export const TIERS = ["root", "intermediate", "issuing", "end entity"] as const;
export type Tier = (typeof TIERS)[number];

export const COMMON_NAME: Record<Tier, string> = {
  root: "Lab root CA (simulated)", intermediate: "Lab intermediate CA (simulated)",
  issuing: "Lab issuing CA (simulated)", "end entity": "Lab end entity (simulated)",
};
/**
 * The page's default from the root down: a composite of RFC 10073 at every tier, ECDSA ones, which every tool the lab
 * is checked against covers (Bouncy Castle, strongSwan's composite plugin, and certval, which lacks the brainpool and
 * Ed448 ones), and whose keys need no RSA key generation. No CA key has a P-256 part: Chrome (Google, 2026-12-03), Apple
 * (Root Program Policy 2.1, section 1.7.1), Microsoft (Trusted Root Program, 2026-12-04) and Mozilla (dev-security-policy,
 * 2026-12-11) each set dates in 2027 for ending ECDSA P-256 CA keys in their own root programs. Composites are not in
 * those programs, but the lab's default CA tiers follow the same rule; only the end entity keeps P-256.
 */
export const COMPOSITE_DEFAULT: readonly string[] = [
  "id-MLDSA87-ECDSA-P384-SHA512", "id-MLDSA65-ECDSA-P384-SHA512", "id-MLDSA65-ECDSA-P384-SHA512", "id-MLDSA44-ECDSA-P256-SHA256",
];

/** Days of validity from a minute before the hierarchy was made: each inside its issuer's. */
export const VALIDITY_DAYS: Record<Tier, number> = { root: 365, intermediate: 270, issuing: 180, "end entity": 30 };
/** The pathLenConstraint each CA below the root carries. */
export const PATH_LEN: Partial<Record<Tier, number>> = { intermediate: 1, issuing: 0 };
const DAY_MS = 86_400_000;

export const CHECK = {
  requestSignature: "signature verifies over the CertificationRequestInfo",
  isCa: "is a CA",
  pathLength: "path length allowed by the CAs above",
  mayCertSign: "may sign certificates",
  within: "valid within its issuer's period (a CA practice)",
  notCa: "is not a CA",
} as const;

/** Each way the page breaks the hierarchy, and the tier whose checks must show it. */
export const HIERARCHY_TAMPERS = [
  { id: "request-signature", label: "Change one byte of the end entity's request signature", tier: "end entity" },
  { id: "intermediate-not-ca", label: "Issue the intermediate without cA", tier: "intermediate" },
  { id: "path-length", label: "Give the intermediate pathLenConstraint 0", tier: "issuing" },
  { id: "beyond-issuer", label: "Let the end entity outlive the issuing CA", tier: "end entity" },
  { id: "no-cert-sign", label: "Issue the issuing CA without keyCertSign", tier: "issuing" },
  { id: "revoked", label: "Revoke the end entity on the issuing CA's CRL", tier: "end entity" },
  { id: "stale-crl", label: "Let the CRL's nextUpdate pass", tier: "end entity" },
  { id: "crl-other-key", label: "Sign the CRL with another key", tier: "end entity" },
  { id: "crl-number", label: "Publish a CRL whose number does not increase", tier: "end entity" },
  { id: "no-crl-sign", label: "Issue the issuing CA without cRLSign", tier: "end entity" },
] as const;
export type HierarchyTamperId = (typeof HIERARCHY_TAMPERS)[number]["id"];

/**
 * The checks each breakage must fail, and no others, in the order they are reported: one,
 * except a CRL signed with another key by a composite CA, which fails both halves of the
 * composite signature, and an intermediate issued without cA, which still asserts
 * keyCertSign and so breaks the key usage rule of RFC 5280 section 4.2.1 as well as section 6.1.4 (k). The
 * request's signature is changed in its last byte, which for a composite is in the
 * traditional part.
 */
export function expectedHierarchyFailure(h: Hierarchy, id: HierarchyTamperId): string[] {
  switch (id) {
    case "request-signature":
      return [h.tiers[3].party.alg.kind === "composite" ? "traditional part verifies over M'" : CHECK.requestSignature];
    case "intermediate-not-ca": return [PROFILE_CHECK.keyCertSign, CHECK.isCa];
    case "path-length": return [CHECK.pathLength];
    case "beyond-issuer": return [CHECK.within];
    case "no-cert-sign": return [CHECK.mayCertSign];
    case "revoked": return [CRL_CHECK.notRevoked];
    case "stale-crl": return [CRL_CHECK.current];
    case "crl-other-key":
      return h.tiers[2].party.alg.kind === "composite"
        ? [crlCheckName("ML-DSA part verifies over M'"), crlCheckName("traditional part verifies over M'")]
        : [crlCheckName("signature verifies over the TBSCertList")];
    case "crl-number": return [CRL_CHECK.increases];
    case "no-crl-sign": return [CRL_CHECK.mayCrlSign];
  }
}

export interface TierCert {
  tier: Tier;
  party: Party;
  /** The request it sent its issuer (none for the root), and the issuer's checks of it. */
  request?: Uint8Array;
  requestChecks?: CertCheck[];
  /** Absent when the issuer refused the request. */
  der?: Uint8Array;
  cert?: Certificate;
}

/** The issuing CA's CRL as published, and the CRL number the relying party saw before it. */
export interface PublishedCrl {
  der: Uint8Array;
  list: CertList;
  lastSeen: bigint;
}

export interface Hierarchy {
  tiers: TierCert[];
  madeAt: Date;
  broken?: HierarchyTamperId;
  /** Absent only when the issuing CA was not issued. */
  crl?: PublishedCrl;
}

interface Clock {
  madeAt: Date;
  notBefore: Date;
  until: (tier: Tier) => Date;
}

function clockOf(at: Date): Clock {
  const madeAt = new Date(Math.floor(at.getTime() / 1000) * 1000);
  return { madeAt, notBefore: new Date(madeAt.getTime() - 60_000), until: (tier) => new Date(madeAt.getTime() + VALIDITY_DAYS[tier] * DAY_MS) };
}

/** What a tier's certificate carries as the page issues it, and as each breakage changes it. */
function profile(tier: Tier, t?: HierarchyTamperId): { ca: boolean; pathLen?: number; usages: number[] } {
  if (tier === "end entity") return { ca: false, usages: [KU.digitalSignature] };
  const ca = !(tier === "intermediate" && t === "intermediate-not-ca");
  const pathLen = tier === "intermediate" && t === "path-length" ? 0 : PATH_LEN[tier];
  // The issuing CA also signs its CMP messages with its own key (lib/pki/cmp.ts), as a CA signs OCSP responses directly, so
  // it asserts digitalSignature too: RFC 5280 keeps keyCertSign and cRLSign for certificates and CRLs, and RFC 9483 section
  // 1.2 asks digitalSignature of a CMP protection certificate with keyUsage.
  const signs = tier === "issuing" ? [KU.digitalSignature] : [];
  const usages = tier === "issuing" && t === "no-cert-sign" ? [...signs, KU.cRLSign]
    : tier === "issuing" && t === "no-crl-sign" ? [...signs, KU.keyCertSign] : [...signs, KU.keyCertSign, KU.cRLSign];
  return { ca, ...(pathLen === undefined ? {} : { pathLen }), usages };
}

function tbsCertificate(o: { issuer: Party; subjectName: Uint8Array; spki: Uint8Array; subjectKey: Uint8Array;
  notBefore: Date; notAfter: Date; ca: boolean; pathLen?: number; usages: number[]; selfSigned: boolean;
  random: (n: number) => Uint8Array; }): Uint8Array {
  const bc = o.ca ? seq(boolean(true), ...(o.pathLen === undefined ? [] : [integer(o.pathLen)])) : seq();
  const extensions = [
    seq(oid(OID.basicConstraints), boolean(true), octetString(bc)),
    keyUsageExt(o.usages),
    seq(oid(OID.subjectKeyIdentifier), octetString(octetString(keyIdentifier(o.subjectKey)))),
    ...(o.selfSigned ? [] : [seq(oid(OID.authorityKeyIdentifier), octetString(seq(context(0, o.issuer.keyId, false))))]),
  ];
  return seq(context(0, integer(2)), integer(serial(o.random)), seq(oid(o.issuer.alg.oid)), o.issuer.name,
    seq(time(o.notBefore), time(o.notAfter)), o.subjectName, o.spki, context(3, seq(...extensions)));
}

function signed(tbs: Uint8Array, issuer: Party, signature: Uint8Array): Uint8Array {
  return seq(tbs, seq(oid(issuer.alg.oid)), bitString(signature));
}

function rootTbs(root: Party, c: Clock, t: HierarchyTamperId | undefined, random: (n: number) => Uint8Array): Uint8Array {
  return tbsCertificate({ issuer: root, subjectName: root.name, spki: seq(seq(oid(root.alg.oid)), bitString(root.publicKey)),
    subjectKey: root.publicKey, notBefore: c.notBefore, notAfter: c.until("root"), ...profile("root", t), selfSigned: true, random });
}

/** The issuer's side of one step: the request checked, and the TBSCertificate it would sign if the request passes. */
function answer(issuer: Party, issuerCert: Certificate | undefined, tier: Tier, request: Uint8Array, c: Clock,
  t: HierarchyTamperId | undefined, random: (n: number) => Uint8Array): { requestChecks: CertCheck[]; tbs?: Uint8Array } {
  const req = readRequest(request);
  const requestChecks = checkRequest(req);
  if (!issuerCert || !requestChecks.every((x) => x.ok)) return { requestChecks };
  const notAfter = tier === "end entity" && t === "beyond-issuer" ? new Date(c.until("issuing").getTime() + DAY_MS) : c.until(tier);
  const tbs = tbsCertificate({ issuer, subjectName: req.subject.raw, spki: seq(req.spkiAlgorithm.raw, bitString(req.publicKey)),
    subjectKey: req.publicKey, notBefore: c.notBefore, notAfter, ...profile(tier, t), selfSigned: false, random });
  return { requestChecks, tbs };
}

function broken(request: Uint8Array, tier: Tier, t?: HierarchyTamperId): Uint8Array {
  if (tier !== "end entity" || t !== "request-signature") return request;
  const out = request.slice();
  out[out.length - 1] ^= 0x01;
  return out;
}

function withCert(entry: Omit<TierCert, "cert">): TierCert {
  return entry.der ? { ...entry, cert: readCertificate(entry.der) } : entry;
}

/**
 * What the issuing CA puts in its CRL, after issuing the end entity: one earlier end entity
 * revoked as superseded, so that the list is never empty; the end entity itself too, for
 * keyCompromise, when it is to be revoked. thisUpdate is when the hierarchy was made and
 * nextUpdate a week later, or both past for a stale CRL. The relying party last saw CRL
 * number 1, so number 2 increases it and a repeated 1 does not.
 */
function crlContent(issuing: Party, tiers: TierCert[], c: Clock, t: HierarchyTamperId | undefined,
  random: (n: number) => Uint8Array): { content: CrlContent; lastSeen: bigint } {
  const revoked: RevokedEntry[] = [{ serial: serial(random), revocationDate: c.notBefore, reason: SUPERSEDED }];
  const endEntity = tiers[3]?.cert;
  if (t === "revoked" && endEntity) revoked.push({ serial: endEntity.serial, revocationDate: c.madeAt, reason: KEY_COMPROMISE });
  const stale = t === "stale-crl";
  return {
    content: { algOid: issuing.alg.oid, issuerName: issuing.name, issuerKeyId: issuing.keyId,
      thisUpdate: stale ? c.notBefore : c.madeAt, nextUpdate: stale ? c.madeAt : new Date(c.madeAt.getTime() + CRL_LIFETIME_MS),
      number: t === "crl-number" ? 1n : 2n, revoked },
    lastSeen: 1n,
  };
}

function published(content: CrlContent, signature: Uint8Array, lastSeen: bigint): PublishedCrl {
  const der = signedCrl(tbsCertList(content), content.algOid, signature);
  return { der, list: readCrl(der), lastSeen };
}

const browserRandom = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** A hierarchy of any of the lab's 21 algorithms per tier, `algs` from the root down. */
export async function makeHierarchy(algs: readonly string[], at = new Date(), random = browserRandom,
  t?: HierarchyTamperId): Promise<Hierarchy> {
  const parties: Party[] = [];
  for (let i = 0; i < TIERS.length; i++) parties.push(await party(algs[i], COMMON_NAME[TIERS[i]], random));
  return hierarchyOf(parties, at, random, t);
}

/**
 * The same over key holders made elsewhere, one per tier from the root down: an issuing CA whose key is in a token
 * signs its request, the end entity's certificate and the CRL through the token.
 */
export async function hierarchyOf(parties: readonly Party[], at = new Date(), random = browserRandom,
  t?: HierarchyTamperId): Promise<Hierarchy> {
  const algs = parties.map((p) => p.alg.name);
  const c = clockOf(at);
  const rTbs = rootTbs(parties[0], c, t, random);
  const tiers: TierCert[] = [withCert({ tier: "root", party: parties[0], der: signed(rTbs, parties[0], await parties[0].sign(rTbs)) })];
  for (let i = 1; i < TIERS.length; i++) {
    const tier = TIERS[i];
    const request = broken(await makeRequest(parties[i]), tier, t);
    const { requestChecks, tbs } = answer(parties[i - 1], tiers[i - 1].cert, tier, request, c, t, random);
    const der = tbs ? signed(tbs, parties[i - 1], await parties[i - 1].sign(tbs)) : undefined;
    tiers.push(withCert({ tier, party: parties[i], request, requestChecks, ...(der ? { der } : {}) }));
  }
  let crl: PublishedCrl | undefined;
  if (tiers[2].cert) {
    const { content, lastSeen } = crlContent(parties[2], tiers, c, t, random);
    const signer = t === "crl-other-key" ? await party(algs[2], "Another key", random) : parties[2];
    crl = published(content, await signer.sign(tbsCertList(content)), lastSeen);
  }
  return { tiers, madeAt: c.madeAt, ...(t ? { broken: t } : {}), ...(crl ? { crl } : {}) };
}

/** The same for ML-DSA alone, at once: what the page shows before it can wait for anything. */
export function makeMlDsaHierarchy(sets: readonly SetName[], at = new Date(), random = browserRandom,
  t?: HierarchyTamperId): Hierarchy {
  const parties: MlDsaParty[] = TIERS.map((tier, i) => mlDsaParty(sets[i], COMMON_NAME[tier], random));
  const c = clockOf(at);
  const rTbs = rootTbs(parties[0], c, t, random);
  const tiers: TierCert[] = [withCert({ tier: "root", party: parties[0], der: signed(rTbs, parties[0], parties[0].signNow(rTbs)) })];
  for (let i = 1; i < TIERS.length; i++) {
    const tier = TIERS[i];
    const request = broken(makeRequestNow(parties[i]), tier, t);
    const { requestChecks, tbs } = answer(parties[i - 1], tiers[i - 1].cert, tier, request, c, t, random);
    const der = tbs ? signed(tbs, parties[i - 1], parties[i - 1].signNow(tbs)) : undefined;
    tiers.push(withCert({ tier, party: parties[i], request, requestChecks, ...(der ? { der } : {}) }));
  }
  let crl: PublishedCrl | undefined;
  if (tiers[2].cert) {
    const { content, lastSeen } = crlContent(parties[2], tiers, c, t, random);
    const signer = t === "crl-other-key" ? mlDsaParty(sets[2], "Another key", random) : parties[2];
    crl = published(content, signer.signNow(tbsCertList(content)), lastSeen);
  }
  return { tiers, madeAt: c.madeAt, ...(t ? { broken: t } : {}), ...(crl ? { crl } : {}) };
}

export interface TierReport {
  tier: Tier;
  /** The issuer's checks of the request (none for the root). */
  request: CertCheck[];
  /** The certificate's checks; empty when the request was refused. */
  checks: CertCheck[];
}

function add(checks: CertCheck[], name: string, ok: boolean, detail: string) {
  checks.push({ name, ok, detail });
}

/**
 * The path checked at `at`. The root, the trust anchor, gets its own checks; the
 * path below it, x1 (intermediate) to x3 (end entity), is processed as RFC 5280
 * section 6.1 does, max_path_length starting at n = 3. A tier whose request was
 * refused, and every tier below it, has no certificate and no checks.
 */
export function checkPath(h: Hierarchy, at: Date): TierReport[] {
  const missing = h.tiers.findIndex((t) => !t.cert);
  const present = h.tiers.slice(0, missing === -1 ? h.tiers.length : missing);
  const checks = checkCertificatePath(present.map((t) => t.cert!), at, {
    names: present.map((t) => (t.tier === "end entity" ? t.tier : `${t.tier} CA`)),
    endsWithEndEntity: present.length === h.tiers.length,
    pathLength: h.tiers.length - 1,
    crls: h.crl ? [{ list: h.crl.list, lastSeen: h.crl.lastSeen }] : [],
  });
  return h.tiers.map((t, i) => ({ tier: t.tier, request: i === 0 ? [] : t.requestChecks ?? [], checks: checks[i] ?? [] }));
}

/** A CRL the relying party holds, and the CRL number it last saw from the same issuer, if any. */
export interface HeldCrl {
  list: CertList;
  lastSeen?: bigint;
}

export interface PathCheckOptions {
  /** What the details call each certificate, root first ("certificate 1" and so on by default). */
  names?: readonly string[];
  /** Whether the last certificate is the end entity, as it is unless the path stops at a CA (true by default). */
  endsWithEndEntity?: boolean;
  /** The n of RFC 5280 section 6.1, max_path_length's start: the certificates below the trust anchor by default. */
  pathLength?: number;
  /** The CRLs held, each applied to every certificate below the root that its issuer issued (section 6.1.3 (a)(3)). */
  crls?: readonly HeldCrl[];
}

/**
 * The checks of each certificate of `path`, root first, at `at`, as RFC 5280 section 6.1 processes a path. The root,
 * the trust anchor, gets its own checks. Each certificate below it gets its own checks (x509.ts) with its issuer's key
 * (an ECDSA signature taking its curve from that key), the names chaining, the key identifiers, and a validity inside
 * its issuer's, which is a CA practice and named as one. Each CA below the root, prepared to issue the next
 * certificate (section 6.1.4, steps (k) to (n)), must be a CA, within the path length the CAs above it allow (a
 * self-issued one not counting, step (l)), and allowed to sign certificates; the end entity must not be a CA. Each
 * certificate's revocation is checked from a CRL its issuer published, if one is held, as section 6.3.3 checks a
 * complete CRL. Still not the whole algorithm: no policies and no name constraints.
 */
export function checkCertificatePath(path: readonly Certificate[], at: Date, opts: PathCheckOptions = {}): CertCheck[][] {
  if (!path.length) return [];
  const label = (i: number) => opts.names?.[i] ?? `certificate ${i + 1}`;
  const endsWithEndEntity = opts.endsWithEndEntity ?? true;
  const root = path[0];
  const rootChecks = checkCertificate(root, root.publicKey, at, ecdsaKey(root.spkiAlgorithm));
  const self = equalBytes(root.issuer.raw, root.subject.raw);
  add(rootChecks, "issuer is its own subject", self, self ? "self-issued: issuer and subject are the same bytes"
    : "the issuer name is not its own subject name");
  caProperties(rootChecks, root);
  const reports = [rootChecks];

  let maxPathLength = opts.pathLength ?? path.length - 1;
  for (let i = 1; i < path.length; i++) {
    const cert = path[i];
    const issuer = path[i - 1];
    const issuerName = label(i - 1);
    const checks = checkCertificate(cert, issuer.publicKey, at, ecdsaKey(issuer.spkiAlgorithm));
    const named = equalBytes(cert.issuer.raw, issuer.subject.raw);
    add(checks, "issuer is its issuer's subject", named, named ? `the issuer name equals the ${issuerName}'s subject, byte for byte`
      : `the issuer name is not the ${issuerName}'s subject`);
    const aki = authorityKeyId(cert);
    const ski = subjectKeyId(issuer);
    const linked = !!aki && !!ski && equalBytes(aki, ski);
    add(checks, "authority key identifier is the issuer's", linked, linked ? `authorityKeyIdentifier equals the ${issuerName}'s subjectKeyIdentifier`
      : !aki ? "no authorityKeyIdentifier" : `authorityKeyIdentifier is not the ${issuerName}'s subjectKeyIdentifier`);
    const within = cert.notBefore >= issuer.notBefore && cert.notAfter <= issuer.notAfter;
    add(checks, CHECK.within, within, `${cert.notBefore.toISOString()} to ${cert.notAfter.toISOString()}, its issuer's `
      + `${issuer.notBefore.toISOString()} to ${issuer.notAfter.toISOString()}; a CA practice, not a rule of RFC 5280`);
    const bc = basicConstraints(cert);
    if (endsWithEndEntity && i === path.length - 1) {
      add(checks, CHECK.notCa, bc?.cA !== true, bc ? `basicConstraints cA ${bc.cA ? "TRUE" : "FALSE"}` : "no basicConstraints");
    } else {
      // Preparation for the next certificate, section 6.1.4: (k) a CA, (l) and (m) the path length, (n) keyCertSign.
      add(checks, CHECK.isCa, bc?.cA === true, bc ? `basicConstraints cA ${bc.cA ? "TRUE" : "FALSE"} (RFC 5280 section 6.1.4 (k))`
        : "no basicConstraints (RFC 5280 section 6.1.4 (k))");
      const selfIssued = equalBytes(cert.issuer.raw, cert.subject.raw);
      const allowed = selfIssued || maxPathLength > 0;
      add(checks, CHECK.pathLength, allowed, selfIssued
        ? `self-issued, so it does not count against max_path_length, which stays ${maxPathLength} (RFC 5280 section 6.1.4 (l))`
        : `max_path_length was ${maxPathLength} on reaching this CA`
          + `${allowed ? ", so it may issue below it" : ", so no CA may follow it"} (RFC 5280 section 6.1.4 (l))`);
      if (!selfIssued) maxPathLength -= 1;
      if (bc?.pathLen !== undefined && bc.pathLen < maxPathLength) maxPathLength = bc.pathLen; // (m)
      checks.push(maySignCertificates(cert, " (RFC 5280 section 6.1.4 (n))"));
    }
    // Its revocation status, section 6.1.3 (a)(3), from each CRL its issuer published, as section 6.3 uses one.
    for (const crl of opts.crls ?? []) {
      if (equalBytes(crl.list.issuer.raw, cert.issuer.raw)) checks.push(...checkRevocation(crl.list, cert, issuer, at, crl.lastSeen));
    }
    reports.push(checks);
  }
  return reports;
}

/** The root's own CA properties: a CA, and allowed to sign certificates. */
function caProperties(checks: CertCheck[], cert: Certificate) {
  const bc = basicConstraints(cert);
  add(checks, CHECK.isCa, bc?.cA === true, bc ? `basicConstraints cA ${bc.cA ? "TRUE" : "FALSE"}` : "no basicConstraints");
  checks.push(maySignCertificates(cert, ""));
}
