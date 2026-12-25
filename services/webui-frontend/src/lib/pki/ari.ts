/**
 * ACME Renewal Information (RFC 9773): the identifier of a certificate (section 4.1), the window a server suggests for its
 * renewal and the client's choice of a time in it (section 4.2). `acme.ts` serves and asks for them.
 *
 * The identifier is made of two fields of the certificate, the keyIdentifier of its authorityKeyIdentifier extension and
 * its serial number, so a certificate without the extension has none, and `certificateId` says so rather than make one up:
 * `/ca`'s Merkle Tree certificates (draft-ietf-plants-merkle-tree-certs-09) are such.
 *
 * RFC 9773 leaves the window to the server. The model's is the one Let's Encrypt's Boulder v0.20261214.0 computes
 * (core/objects.go), so that CI can hold the two against each other.
 */
import { authorityKeyId } from "./build";
import { decode, integer } from "./der";
import { b64u } from "./jose";
import type { Certificate } from "./x509";

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

export interface RenewalWindow { start: Date; end: Date }

/**
 * Section 4.1: base64url, without padding, of the authorityKeyIdentifier's keyIdentifier, a period, and base64url of the
 * serial number's DER content octets (no tag or length; a leading zero octet kept). Undefined without a keyIdentifier.
 */
export function certificateId(cert: Certificate): string | undefined {
  const aki = authorityKeyId(cert);
  return aki && `${b64u(aki)}.${b64u(decode(integer(cert.serial)).value)}`;
}

const toSecond = (ms: number) => new Date(Math.floor(ms / 1000) * 1000);

/**
 * The window for a certificate not revoked: a hundredth of its validity period to each side of the time a third of the
 * period before its end, half for a period under ten days. The period counts its last second (RFC 5280 section 4.1.2).
 */
export function suggestedWindow(cert: { notBefore: Date; notAfter: Date }): RenewalWindow {
  const period = cert.notAfter.getTime() + 1000 - cert.notBefore.getTime();
  const ideal = cert.notAfter.getTime() - period / (period < 10 * DAY_MS ? 2 : 3);
  return { start: toSecond(ideal - period / 100), end: toSecond(ideal + period / 100) };
}

/** The window for a revoked certificate: from an hour to half an hour ago, so that a client renews at once. */
export function pastWindow(now: Date): RenewalWindow {
  return { start: toSecond(now.getTime() - HOUR_MS), end: toSecond(now.getTime() - HOUR_MS / 2) };
}

/** A time RFC 3339 writes: a date, "T", a time, and "Z" or an offset. */
const RFC3339 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/i;

/**
 * The window of a RenewalInfo object, or undefined for one a client must treat as no answer: no window, a time that is
 * not RFC 3339's, or an end that equals or precedes the start (section 4.2).
 */
export function readWindow(renewalInfo: Record<string, unknown>): RenewalWindow | undefined {
  const w = renewalInfo.suggestedWindow as Record<string, unknown> | null | undefined;
  const [start, end] = [w?.start, w?.end].map((t) => (typeof t === "string" && RFC3339.test(t) ? new Date(t) : new Date(NaN)));
  return end > start ? { start, end } : undefined;
}

/** Step 2 of section 4.2's algorithm: a uniform random time in the window, from four random bytes. */
export function pickTime(w: RenewalWindow, random: (n: number) => Uint8Array): Date {
  const fraction = new DataView(random(4).slice().buffer).getUint32(0) / 2 ** 32;
  return new Date(w.start.getTime() + fraction * (w.end.getTime() - w.start.getTime()));
}
