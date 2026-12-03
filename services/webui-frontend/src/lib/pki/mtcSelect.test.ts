/**
 * Which Merkle Tree certificate a TLS server sends, draft-ietf-plants-merkle-tree-certs-09 section 8 with
 * draft-ietf-tls-trust-anchor-ids-08 (checklist row 4.4h.25): section 8.2.1's example of CA 32473.100, log 8 and
 * landmark 42, the relying party's IDs as its landmark state ages, and the server's choice in each case.
 */
import { describe, expect, it } from "vitest";
import { hex, pemBlocks } from "./der";
import { certificateWithProperties, chooseCertificate, idsToRequest, landmarkRelativeCandidate, standaloneCandidate } from "./mtcSelect";
import { decodeCertificateProperties, decodePattern, encodeRequestedTrustAnchors, patternToText, taiFromDotted, taiToDotted } from "./tai";

const ca = taiFromDotted("32473.100");
const standalone = standaloneCandidate(ca);
const relative = (l: number) => landmarkRelativeCandidate(ca, 8, l);
const patternText = (p: Uint8Array) => patternToText(decodePattern(p) as never);

describe("the candidates' properties, section 8.2.1", () => {
  it("standalone: ID 32473.100, pattern 32473.100.2.{0-}.{0-}, no other property, and configured as a fallback too", () => {
    expect(taiToDotted(standalone.properties.id!)).toBe("32473.100");
    expect(standalone.properties.groups!.map(patternText)).toEqual(["32473.100.2.{0-}.{0-}"]);
    expect(standalone.properties.others).toBeUndefined();
    expect(standalone.fallback).toBe(true);
  });

  it("landmark-relative from landmark 42 of log 8: ID 32473.100.1.8.42, pattern 32473.100.2.8.{42-}, never a fallback", () => {
    const r = relative(42);
    expect(taiToDotted(r.properties.id!)).toBe("32473.100.1.8.42");
    expect(r.properties.groups!.map(patternText)).toEqual(["32473.100.2.8.{42-}"]);
    // TAI -08 drops -07's trust_anchor_negotiation property: the list holds the two properties and nothing else.
    expect(r.properties.others).toBeUndefined();
    expect(r.fallback).toBe(false);
  });

  it("travels in TAI -08 section 7.3's PEM form: CERTIFICATE PROPERTIES, then the certificate", () => {
    const pem = certificateWithProperties(relative(42).properties, Uint8Array.of(0x30, 0x00));
    expect(pem.startsWith("-----BEGIN CERTIFICATE PROPERTIES-----\n")).toBe(true);
    const props = decodeCertificateProperties(pemBlocks(pem, "CERTIFICATE PROPERTIES")[0]);
    expect(taiToDotted(props.id!)).toBe("32473.100.1.8.42");
    expect(hex(pemBlocks(pem, "CERTIFICATE")[0])).toBe("3000");
  });
});

describe("what the relying party sends, section 8.2.1", () => {
  const state = { logNumber: 8, landmark: 42, updatedAt: 1_000n };

  it("up to date as of landmark 42 of log 8, it sends 32473.100.2.8.42", () => {
    const { ids } = idsToRequest(ca, state, 1_000n + 3_600n, 86_400n);
    expect(ids.map(taiToDotted)).toEqual(["32473.100.2.8.42"]);
    expect(hex(encodeRequestedTrustAnchors(ids))).toBe("0008" + "07" + "81fd596402082a");
  });

  it("too stale, or with no landmark, it sends the CA ID alone, 32473.100", () => {
    expect(idsToRequest(ca, state, 1_000n + 86_401n, 86_400n).ids.map(taiToDotted)).toEqual(["32473.100"]);
    expect(idsToRequest(ca, null, 0n, 86_400n).ids.map(taiToDotted)).toEqual(["32473.100"]);
  });
});

describe("which certificate the server sends, sections 8.1 and 8.2", () => {
  const upToDate = [taiFromDotted("32473.100.2.8.42")];

  it("both match the landmark group: the landmark-relative certificate is preferred", () => {
    const c = chooseCertificate([standalone, relative(42)], upToDate);
    expect(c.chosen?.kind).toBe("landmark-relative");
    expect(c.trace.map((t) => t.matched)).toEqual(["one of its group patterns", "one of its group patterns"]);
  });

  it("a landmark the relying party does not know yet (43) does not match: the standalone certificate is sent", () => {
    const c = chooseCertificate([standalone, relative(43)], upToDate);
    expect(c.chosen?.kind).toBe("standalone");
    expect(c.trace[1].matched).toBeNull();
  });

  it("an older active landmark (23) still matches the group of 42", () => {
    expect(chooseCertificate([standalone, relative(23)], upToDate).chosen?.landmark).toBe(23);
  });

  it("a stale relying party sends the CA ID: only the standalone certificate's own ID matches", () => {
    const c = chooseCertificate([standalone, relative(42)], [ca]);
    expect(c.chosen?.kind).toBe("standalone");
    expect(c.trace.map((t) => t.matched)).toEqual(["its trust anchor ID", null]);
  });

  it("no trust_anchors extension, or another CA's IDs: the standalone certificate as a fallback, never the landmark-relative one", () => {
    expect(chooseCertificate([standalone, relative(42)], null).chosen?.kind).toBe("standalone");
    expect(chooseCertificate([standalone, relative(42)], [taiFromDotted("2187.5")]).reason).toMatch(/fallback/);
    const none = chooseCertificate([relative(42)], null);
    expect(none.chosen).toBeNull();
    expect(none.reason).toMatch(/no candidate is configured as a fallback/);
  });
});
