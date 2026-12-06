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
 * too stale it sends the CA ID alone (section 8.2.1). The draft does not say how stale is too stale: here it is a rule
 * the caller sets, a time since the last update and, if the caller asks, no trusted landmark left active.
 *
 * The server's order, one function for choosing and for listing what it has:
 * - a landmark-relative certificate before a standalone one: section 8.2 prefers it when both are usable;
 * - of two of one kind, the newer. While a renewal overlaps, the server holds the old certificate and the new one, and
 *   section 10.4 has negotiation move relying parties to the new one as they receive its landmark's subtrees, the old
 *   one kept for those not yet updated. TAI -08 section 5.4.1 leaves the order of matching candidates to the server.
 * When none matches, the candidate configured as the fallback is sent (a standalone one, never a landmark-relative
 * one), or, with none configured, nothing: the server ends the handshake, as TAI section 5.4 allows. Section 8.2 also
 * lets a server send the standalone one on some connections where both match, to keep it exercised; this model does
 * not.
 *
 * Recovery, TAI -08 section 5.6 (availableTrustAnchors and recover below), as the section writes it: a server that
 * received trust_anchors in the ClientHello lists in EncryptedExtensions the trust anchor IDs of its candidate paths,
 * in its order of preference; a client that got a connection error or a certificate it would not accept looks there for
 * an ID it trusts and makes a new connection asking for that ID alone, at most once.
 */
import { toPem } from "./der";
import { landmarkGroupId, landmarkId } from "./mtcCert";
import {
  encodeCertificateProperties, encodePattern, matchCandidate, taiComponents, taiToDotted,
  type PathProperties, type PatternPair,
} from "./tai";

export interface MtcCandidate {
  kind: "standalone" | "landmark-relative";
  landmark?: number;
  properties: PathProperties;
  /** Configured as a fallback, for a relying party that sent no matching trust anchor ID (TAI -08 section 5.4.1). */
  fallback: boolean;
  /** The log entry it certifies, when the caller says: a later entry is a newer certificate (section 10.4). */
  index?: bigint;
}

function exact(id: Uint8Array): PatternPair[] {
  const c = taiComponents(id);
  if (typeof c === "string") throw new RangeError(c);
  return c.map((v) => ({ min: v, max: v }));
}

/**
 * Section 8.2.1: a standalone certificate's ID and group pattern, caID.2.{0-}.{0-}, configured as a fallback too unless
 * the caller says otherwise (TAI section 5.4.1 lets a server configure a single fallback).
 */
export function standaloneCandidate(caId: Uint8Array, options: { index?: bigint; fallback?: boolean } = {}): MtcCandidate {
  const pattern = encodePattern([...exact(caId), { min: 2n, max: 2n }, { min: 0n, max: null }, { min: 0n, max: null }]);
  return { kind: "standalone", properties: { id: caId, groups: [pattern] }, fallback: options.fallback ?? true, index: options.index };
}

/**
 * Sections 8.2 and 8.2.1: a landmark-relative certificate's ID caID.1.N.L and its pattern caID.2.N.{L-}, configured
 * only as a negotiated certificate (section 8.2: not sent without a signal).
 */
export function landmarkRelativeCandidate(caId: Uint8Array, logNumber: number, landmark: number, index?: bigint): MtcCandidate {
  const pattern = encodePattern([...exact(caId), { min: 2n, max: 2n }, { min: BigInt(logNumber), max: BigInt(logNumber) }, { min: BigInt(landmark), max: null }]);
  return { kind: "landmark-relative", landmark, properties: { id: landmarkId(caId, logNumber, landmark), groups: [pattern] }, fallback: false, index };
}

/**
 * The server's order of preference, best first: landmark-relative before standalone (section 8.2), then the newer
 * certificate (section 10.4). Candidates it does not tell apart keep the order they were given in.
 */
export function preferenceOrder(a: MtcCandidate, b: MtcCandidate): number {
  if (a.kind !== b.kind) return a.kind === "landmark-relative" ? -1 : 1;
  const [x, y] = [a.index ?? 0n, b.index ?? 0n];
  return x === y ? 0 : x > y ? -1 : 1;
}

/** What a relying party knows of its trusted subtrees: the latest landmark it trusts, when that expires, and when it last updated. */
export interface LandmarkState {
  logNumber: number;
  landmark: number;
  updatedAt: bigint;
  /** That landmark's expiry: once it is before now, none of the landmarks it trusts is active, since expiries never fall
   *  (section 6.4.1; expired as mtc-tlog v0.2.0 counts it, see mtcLandmarks.ts). */
  expiry: bigint;
}

/**
 * When a relying party's landmark state is too stale: more than `seconds` after its last update, or also, with
 * `orNoActiveLandmark`, from the moment none of the landmarks it trusts is active. Section 8.2.1 gives no measure.
 */
export interface StaleRule {
  seconds: bigint;
  orNoActiveLandmark?: boolean;
}

/**
 * Section 8.2.1: the trust anchor IDs a relying party sends for one CA: the landmark group of its latest trusted
 * landmark, or the CA ID alone when it has none or its state is too stale by `rule`.
 */
export function idsToRequest(caId: Uint8Array, state: LandmarkState | null, now: bigint, rule: StaleRule): { ids: Uint8Array[]; why: string } {
  if (!state) return { ids: [caId], why: "no trusted landmark: the CA ID alone" };
  if (rule.orNoActiveLandmark && now > state.expiry) {
    return { ids: [caId], why: `landmark ${state.landmark}, the latest it trusts, expired ${now - state.expiry} s ago, so none it trusts is active: the CA ID alone` };
  }
  if (now - state.updatedAt > rule.seconds) return { ids: [caId], why: `landmark state ${now - state.updatedAt} s old, past ${rule.seconds} s: the CA ID alone` };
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
 * The best matching candidate in the server's order (preferenceOrder) wins; otherwise a candidate configured as a
 * fallback is sent; otherwise nothing is sent, and the server ends the handshake.
 */
export function chooseCertificate(candidates: readonly MtcCandidate[], requested: readonly Uint8Array[] | null): Choice {
  const trace = candidates.map((candidate) => {
    if (!requested || !candidate.properties.id) return { candidate, matched: null };
    const m = matchCandidate({ id: candidate.properties.id, groups: candidate.properties.groups ?? [] }, requested);
    return { candidate, matched: m ? (m.by === "id" ? "its trust anchor ID" : "one of its group patterns") : null };
  });
  const matching = trace.filter((t) => t.matched).sort((a, b) => preferenceOrder(a.candidate, b.candidate));
  if (matching.length > 0) {
    const best = matching[0];
    const alike = matching.filter((t) => t.candidate.kind === best.candidate.kind).length;
    const newest = alike > 1 ? `; of the ${alike} of that kind that match, the newest certificate's (section 10.4)` : "";
    if (best.candidate.kind === "landmark-relative") {
      return { chosen: best.candidate, reason: `landmark-relative, matched by ${best.matched}, preferred when both match (section 8.2)${newest}`, trace };
    }
    return { chosen: best.candidate, reason: `standalone, matched by ${best.matched}${newest}`, trace };
  }
  const fallback = candidates.find((c) => c.fallback);
  if (fallback) {
    const why = requested ? "nothing matched" : "the relying party sent no trust anchor IDs";
    return { chosen: fallback, reason: `standalone as the fallback: ${why}, and it is configured as one`, trace };
  }
  return { chosen: null, reason: "nothing matched, and no candidate is configured as a fallback: the server ends the handshake with a handshake_failure alert (TAI section 5.4)", trace };
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, k) => x === b[k]);

/**
 * TAI -08 section 5.6, the server's side: when the ClientHello carried trust_anchors, the AvailableTrustAnchorList it
 * sends in EncryptedExtensions (section 5.1): the trust anchor ID of each candidate path that has one, each ID once,
 * in the server's order of preference. Null when it sends none: the ClientHello had no trust_anchors, or no candidate
 * has an ID, when the server MUST omit the extension. Section 5.6 also counts only paths that meet the rules of
 * Server Certificate Selection under RFC 9846 section 4.5.1 (Certificate), certificate_authorities aside; the client's
 * signature algorithms and server name are not in this model, where every candidate is a form of the site's
 * certificate.
 */
export function availableTrustAnchors(candidates: readonly MtcCandidate[], requested: readonly Uint8Array[] | null): Uint8Array[] | null {
  if (requested === null) return null;
  const ids: Uint8Array[] = [];
  for (const c of [...candidates].sort(preferenceOrder)) {
    const id = c.properties.id;
    if (id && !ids.some((x) => sameBytes(x, id))) ids.push(id);
  }
  return ids.length > 0 ? ids : null;
}

/** How a connection ended, in the terms of TAI -08 section 5.6. */
export type Outcome =
  | { kind: "accepted" }
  /** The server sent no certificate: it ended the handshake. */
  | { kind: "connection error"; why: string }
  /** The certificate did not verify to a trust anchor the client trusts. */
  | { kind: "untrusted certificate"; why: string }
  /** The certificate chains to a trust anchor the client trusts, `anchor`, but the client rejected it for another reason. */
  | { kind: "rejected"; anchor: Uint8Array; why: string };

export interface Recovery {
  /** The trust anchor ID the client asks for alone on a new connection, or null: the error goes to the application. */
  retryWith: Uint8Array | null;
  why: string;
}

/**
 * TAI -08 section 5.6, the client's side, after a first connection that did not end with a certificate it accepts.
 * After a connection error or an untrusted certificate, it looks in the server's EncryptedExtensions (`available`,
 * in the server's order; null when they had no trust_anchors) for a trust anchor ID it trusts (`trusted`). Of
 * several, it selects by the server's order and its own preferences; this client has none of its own, so it takes the
 * first. It then connects again to the same endpoint, asking for that ID alone. With no trust_anchors in
 * EncryptedExtensions, or no ID it trusts there, the error goes to the application. Where the path it was sent chains
 * to a trust anchor it trusts but it rejected the path for another reason (expiry, revocation, a name mismatch, a
 * constraint), it SHOULD NOT select that anchor's ID. It SHOULD retry at most once per connection attempt: the caller
 * does not call this for the new connection.
 */
export function recover(outcome: Outcome, available: readonly Uint8Array[] | null, trusted: readonly Uint8Array[]): Recovery {
  if (outcome.kind === "accepted") return { retryWith: null, why: "the connection succeeded: nothing to recover from" };
  if (!available) return { retryWith: null, why: "the server's EncryptedExtensions had no trust_anchors extension, so the error goes to the application" };
  const excluded = outcome.kind === "rejected" ? outcome.anchor : null;
  const trustedThere = available.filter((id) => trusted.some((t) => sameBytes(t, id)));
  const usable = trustedThere.filter((id) => !(excluded && sameBytes(id, excluded)));
  if (usable.length === 0) {
    const why = excluded && trustedThere.length > 0
      ? `the only ID there that it trusts, ${taiToDotted(excluded)}, is the trust anchor of the path it rejected (${outcome.kind === "rejected" ? outcome.why : ""}), which it does not select again`
      : "no ID there is one it trusts";
    return { retryWith: null, why: `${why}, so the error goes to the application` };
  }
  const skipped = excluded && trustedThere.some((id) => sameBytes(id, excluded)) ? `, leaving out ${taiToDotted(excluded)}, the trust anchor of the path it rejected` : "";
  return {
    retryWith: usable[0],
    why: `it takes ${taiToDotted(usable[0])}, the first ID in the server's list that it trusts${skipped}`,
  };
}

/** TAI -08 section 7.3: the certificate with its properties, as an application/pem-certificate-chain-with-properties file. */
export function certificateWithProperties(properties: PathProperties, certificate: Uint8Array): string {
  return toPem("CERTIFICATE PROPERTIES", encodeCertificateProperties(properties)) + toPem("CERTIFICATE", certificate);
}
