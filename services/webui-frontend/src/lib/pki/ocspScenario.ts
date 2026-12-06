/**
 * `/ca`'s OCSP exchange (lib/pki/ocsp.ts) on its hierarchy: the client asks the issuing CA's responder about the end
 * entity's certificate, a CertID hashed with SHA-256 and a 32-octet nonce (RFC 9919, RFC 9654); the responder answers
 * with the status the issuing CA's CRL gives (revoked if it lists the serial, good otherwise), signed by the CA itself
 * with its own algorithm (ML-DSA, or the composite of the page's default hierarchy, RFC 10073) or by an ML-DSA-65
 * delegate the CA issued; and the client checks the answer (RFC 6960 section 3.2 and its rule for authorized responders (under section 4.2.2)). Each way of
 * breaking it names the check that must catch it. Checklist rows 4.4h.79 and 4.4h.81.
 */
import { mlDsaParty, type Party } from "./build";
import type { Hierarchy } from "./hierarchy";
import {
  certIdFor, checkOcspResponse, delegateCertificate, NONCE, OCSP_CHECK, OCSP_LIFETIME_MS, ocspRequest, readOcspRequest, readOcspResponse, respond,
  type CertStatus, type ReadRequest, type ReadResponse,
} from "./ocsp";
import type { CertCheck } from "./x509";

export const OCSP_SIGNERS = [
  { id: "ca", label: "The issuing CA itself" },
  { id: "delegate", label: "A delegated responder (id-kp-OCSPSigning, id-pkix-ocsp-nocheck)" },
] as const;
export type OcspSignerId = (typeof OCSP_SIGNERS)[number]["id"];

/** Each way the page breaks the exchange, and the client's check that must catch it. */
export const OCSP_TAMPERS = [
  { id: "signature", label: "Change one byte of the answer's signature", check: OCSP_CHECK.signature },
  { id: "nonce", label: "Answer with another request's nonce", check: OCSP_CHECK.nonce },
  { id: "no-ocsp-signing", label: "Sign with a delegate whose certificate lacks id-kp-OCSPSigning", check: OCSP_CHECK.authorized },
  { id: "other-ca", label: "Sign with a delegate the intermediate CA issued", check: OCSP_CHECK.authorized },
  { id: "late", label: "Read the answer after its nextUpdate", check: OCSP_CHECK.thisUpdate },
  { id: "nonce-129", label: "Ask with a 129-octet nonce, over RFC 9654's limit", check: OCSP_CHECK.successful },
  { id: "other-issuer", label: "Ask with a CertID of the intermediate CA's key", check: OCSP_CHECK.successful },
] as const;
export type OcspTamperId = (typeof OCSP_TAMPERS)[number]["id"];

export interface OcspRun {
  signer: OcspSignerId;
  tamper?: OcspTamperId;
  request: Uint8Array;
  readRequest: ReadRequest;
  response: Uint8Array;
  readResponse: ReadResponse;
  /** The delegate's certificate, when a delegate signed. */
  delegate?: Uint8Array;
  checks: CertCheck[];
  status?: CertStatus;
  /** When the client read the answer. */
  at: Date;
}

/**
 * One exchange about `h`'s end entity, at `at`, signed as `signer` says, broken as `tamper` says. The hierarchy must be
 * whole: the issuing CA and the end entity certified.
 */
export async function runOcsp(h: Hierarchy, signer: OcspSignerId, random: (n: number) => Uint8Array, at: Date, tamper?: OcspTamperId): Promise<OcspRun> {
  const ca = h.tiers[2];
  const ee = h.tiers[3];
  if (!ca.cert || !ee.cert) throw new Error("the issuing CA and the end entity must be certified");
  const id = certIdFor(ee.cert, ca.cert);
  const asked = tamper === "other-issuer" ? certIdFor(ee.cert, h.tiers[1].cert!) : id;
  const nonce = random(tamper === "nonce-129" ? 129 : NONCE.requesterMin);
  const request = ocspRequest(asked, nonce);

  const delegateNeeded = signer === "delegate" || tamper === "no-ocsp-signing" || tamper === "other-ca";
  let party: Party = ca.party;
  let delegate: Uint8Array | undefined;
  if (delegateNeeded) {
    party = mlDsaParty("ML-DSA-65", "Lab OCSP responder (simulated)", random);
    const issuer = tamper === "other-ca" ? h.tiers[1].party : ca.party;
    delegate = await delegateCertificate(party, issuer, new Date(h.madeAt.getTime() - 60_000), new Date(h.madeAt.getTime() + 7 * 86_400_000), random,
      tamper !== "no-ocsp-signing");
  }
  const entry = h.crl?.list.revoked.find((r) => r.serial === ee.cert!.serial);
  const statusOf = (serial: bigint): CertStatus | undefined => (serial !== ee.cert!.serial ? undefined
    : entry ? { kind: "revoked", at: entry.revocationDate, ...(entry.reason === undefined ? {} : { reason: entry.reason }) } : { kind: "good" });
  // The nonce breakage answers another request: the same question, another nonce.
  const answered = tamper === "nonce" ? ocspRequest(asked, random(NONCE.requesterMin)) : request;
  let response = await respond(answered, { ca: ca.cert, signer: { party, ...(delegate ? { der: delegate } : {}) }, statusOf, at });
  if (tamper === "signature") {
    response = response.slice();
    response[response.length - (delegate ? delegate.length + 100 : 100)] ^= 0x01;
  }
  const readAt = tamper === "late" ? new Date(at.getTime() + OCSP_LIFETIME_MS + 1000) : at;
  const { checks, status } = checkOcspResponse(response, { certId: id, nonce, ca: ca.cert, at: readAt });
  return { signer, ...(tamper ? { tamper } : {}), request, readRequest: readOcspRequest(request), response, readResponse: readOcspResponse(response),
    ...(delegate ? { delegate } : {}), checks, ...(status ? { status } : {}), at: readAt };
}
