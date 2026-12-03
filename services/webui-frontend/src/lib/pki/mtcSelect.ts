/**
 * Which Merkle Tree certificate a TLS server sends, draft-ietf-plants-merkle-tree-certs-09 section 8 with
 * draft-ietf-tls-trust-anchor-ids-08 (Internet-Drafts of 2 December 2026, work in progress).
 *
 * An authenticating party holds, for one log entry, a standalone certificate and perhaps a landmark-relative one.
 * - The standalone one has the CA ID as its trust anchor ID and the group pattern caID.2.{0-}.{0-} (sections 8.1,
 *   8.2.1). It may be sent without a signal (section 8.1), so it is configured as a fallback too.
 * - The landmark-relative one, from landmark L of log N, has the ID caID.1.N.L and the pattern caID.2.N.{L-}. It
 *   SHOULD NOT be sent without a signal that the relying party trusts the landmark (section 8.2), so it is configured
 *   only as a negotiated certificate. TAI -08 section 5.4.1 recommends configuring negotiated and fallback
 *   certificates separately; -07 marked such a path with a trust_anchor_negotiation property instead, which -08
 *   removes.
 * A relying party whose latest trusted landmark is L of log N sends the landmark group caID.2.N.L; if that state is
 * too stale it sends the CA ID alone (section 8.2.1). The draft does not say how stale is too stale: here it is a
 * value the caller sets. When both certificates match, the landmark-relative one is preferred (section 8.2); when
 * neither does, the standalone one is sent as the fallback, the landmark-relative one never. Section 8.2 also lets a
 * server send the standalone one on some connections where both match, to keep it exercised; this model does not.
 */
import { toPem } from "./der";
import { landmarkGroupId, landmarkId } from "./mtcCert";
import { encodeCertificateProperties, encodePattern, matchCandidate, taiComponents, type PathProperties, type PatternPair } from "./tai";

export interface MtcCandidate {
  kind: "standalone" | "landmark-relative";
  landmark?: number;
  properties: PathProperties;
  /** Configured as a fallback, for a relying party that sent no matching trust anchor ID (TAI -08 section 5.4.1). */
  fallback: boolean;
}

function exact(id: Uint8Array): PatternPair[] {
  const c = taiComponents(id);
  if (typeof c === "string") throw new RangeError(c);
  return c.map((v) => ({ min: v, max: v }));
}

/** Section 8.2.1: a standalone certificate's ID and group pattern, caID.2.{0-}.{0-}, configured as a fallback too. */
export function standaloneCandidate(caId: Uint8Array): MtcCandidate {
  const pattern = encodePattern([...exact(caId), { min: 2n, max: 2n }, { min: 0n, max: null }, { min: 0n, max: null }]);
  return { kind: "standalone", properties: { id: caId, groups: [pattern] }, fallback: true };
}

/**
 * Sections 8.2 and 8.2.1: a landmark-relative certificate's ID caID.1.N.L and its pattern caID.2.N.{L-}, configured
 * only as a negotiated certificate (section 8.2: not sent without a signal).
 */
export function landmarkRelativeCandidate(caId: Uint8Array, logNumber: number, landmark: number): MtcCandidate {
  const pattern = encodePattern([...exact(caId), { min: 2n, max: 2n }, { min: BigInt(logNumber), max: BigInt(logNumber) }, { min: BigInt(landmark), max: null }]);
  return { kind: "landmark-relative", landmark, properties: { id: landmarkId(caId, logNumber, landmark), groups: [pattern] }, fallback: false };
}

/** What a relying party knows of its trusted subtrees: the latest landmark it trusts, and when it last updated. */
export interface LandmarkState {
  logNumber: number;
  landmark: number;
  updatedAt: bigint;
}

/**
 * Section 8.2.1: the trust anchor IDs a relying party sends for one CA: the landmark group of its latest trusted
 * landmark, or the CA ID alone when it has none or its state is older than `staleAfter` seconds.
 */
export function idsToRequest(caId: Uint8Array, state: LandmarkState | null, now: bigint, staleAfter: bigint): { ids: Uint8Array[]; why: string } {
  if (!state) return { ids: [caId], why: "no trusted landmark: the CA ID alone" };
  if (now - state.updatedAt > staleAfter) return { ids: [caId], why: `landmark state ${now - state.updatedAt} s old, past ${staleAfter} s: the CA ID alone` };
  return { ids: [landmarkGroupId(caId, state.logNumber, state.landmark)], why: `the landmark group of landmark ${state.landmark} of log ${state.logNumber}` };
}

export interface Choice {
  chosen: MtcCandidate | null;
  reason: string;
  /** How each candidate fared against the requested IDs. */
  trace: { candidate: MtcCandidate; matched: string | null }[];
}

/**
 * Which candidate to send. `requested` is null when the relying party sent no trust_anchors extension.
 * Matching candidates win, the landmark-relative one first; otherwise a candidate configured as a fallback is sent;
 * otherwise nothing is sent (the server MAY end the handshake).
 */
export function chooseCertificate(candidates: readonly MtcCandidate[], requested: readonly Uint8Array[] | null): Choice {
  const trace = candidates.map((candidate) => {
    if (!requested || !candidate.properties.id) return { candidate, matched: null };
    const m = matchCandidate({ id: candidate.properties.id, groups: candidate.properties.groups ?? [] }, requested);
    return { candidate, matched: m ? (m.by === "id" ? "its trust anchor ID" : "one of its group patterns") : null };
  });
  const matching = trace.filter((t) => t.matched);
  const relative = matching.find((t) => t.candidate.kind === "landmark-relative");
  if (relative) return { chosen: relative.candidate, reason: `landmark-relative, matched by ${relative.matched}, preferred when both match (section 8.2)`, trace };
  if (matching.length > 0) return { chosen: matching[0].candidate, reason: `standalone, matched by ${matching[0].matched}`, trace };
  const fallback = candidates.find((c) => c.fallback);
  if (fallback) {
    const why = requested ? "nothing matched" : "the relying party sent no trust anchor IDs";
    return { chosen: fallback, reason: `standalone as the fallback: ${why}, and it is configured as one`, trace };
  }
  return { chosen: null, reason: "nothing matched, and no candidate is configured as a fallback", trace };
}

/** TAI -08 section 7.3: the certificate with its properties, as an application/pem-certificate-chain-with-properties file. */
export function certificateWithProperties(properties: PathProperties, certificate: Uint8Array): string {
  return toPem("CERTIFICATE PROPERTIES", encodeCertificateProperties(properties)) + toPem("CERTIFICATE", certificate);
}
