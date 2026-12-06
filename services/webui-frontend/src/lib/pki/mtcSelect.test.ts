/**
 * Which Merkle Tree certificate a TLS server sends, draft-ietf-plants-merkle-tree-certs-09 section 8 with
 * draft-ietf-tls-trust-anchor-ids-08 (checklist row 4.4h.25): section 8.2.1's example of CA 32473.100, log 8 and
 * landmark 42, the relying party's IDs as its landmark state ages, and the server's choice in each case; with the old
 * and the new certificate of a renewal held at once (section 10.4, row 4.4h.58), and the recovery of TAI section 5.6
 * (row 4.4h.57).
 */
import { describe, expect, it } from "vitest";
import { hex, pemBlocks } from "./der";
import {
  availableTrustAnchors, certificateWithProperties, chooseCertificate, idsToRequest, landmarkRelativeCandidate, preferenceOrder, recover,
  standaloneCandidate,
} from "./mtcSelect";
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
  // Landmark 42 expires a week after it was allocated, an hour before the relying party took it.
  const state = { logNumber: 8, landmark: 42, updatedAt: 1_000n, expiry: 1_000n - 3_600n + 604_800n };
  const day = { seconds: 86_400n };

  it("up to date as of landmark 42 of log 8, it sends 32473.100.2.8.42", () => {
    const { ids } = idsToRequest(ca, state, 1_000n + 3_600n, day);
    expect(ids.map(taiToDotted)).toEqual(["32473.100.2.8.42"]);
    expect(hex(encodeRequestedTrustAnchors(ids))).toBe("0008" + "07" + "81fd596402082a");
  });

  it("too stale, or with no landmark, it sends the CA ID alone, 32473.100", () => {
    expect(idsToRequest(ca, state, 1_000n + 86_401n, day).ids.map(taiToDotted)).toEqual(["32473.100"]);
    expect(idsToRequest(ca, null, 0n, day).ids.map(taiToDotted)).toEqual(["32473.100"]);
  });

  it("with the page's default rule, too stale once no landmark it trusts is active, or more than a week after its update", () => {
    const rule = { seconds: 604_800n, orNoActiveLandmark: true };
    // Landmark 42 is active through its expiry (mtc-tlog v0.2.0: expired once the expiry is before now), which comes
    // before a week has passed since the update.
    expect(idsToRequest(ca, state, state.expiry, rule).ids.map(taiToDotted)).toEqual(["32473.100.2.8.42"]);
    const expired = idsToRequest(ca, state, state.expiry + 1n, rule);
    expect(expired.ids.map(taiToDotted)).toEqual(["32473.100"]);
    expect(expired.why).toMatch(/expired 1 s ago, so none it trusts is active/);
    // Without that clause the same moment is not too stale: a week has not passed since the update.
    expect(idsToRequest(ca, state, state.expiry + 1n, { seconds: 604_800n }).ids.map(taiToDotted)).toEqual(["32473.100.2.8.42"]);
    // The week alone, for a landmark that would outlive it: stale once more than a week has passed.
    const longLived = { ...state, expiry: state.updatedAt + 30n * 86_400n };
    expect(idsToRequest(ca, longLived, state.updatedAt + 604_800n, rule).ids.map(taiToDotted)).toEqual(["32473.100.2.8.42"]);
    expect(idsToRequest(ca, longLived, state.updatedAt + 604_801n, rule).why).toMatch(/past 604800 s/);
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

describe("a renewal's overlap, section 10.4: the old certificate and the new one held at once", () => {
  // The old certificate (entry 0) has its landmark-relative form from landmark 1; the new one (entry 10), issued later,
  // is the only standalone one configured as the fallback, and has its landmark-relative form from landmark 3.
  const oldStandalone = standaloneCandidate(ca, { index: 0n, fallback: false });
  const oldRelative = landmarkRelativeCandidate(ca, 8, 1, 0n);
  const newStandalone = standaloneCandidate(ca, { index: 10n });
  const newRelative = landmarkRelativeCandidate(ca, 8, 3, 10n);
  const all = [oldStandalone, oldRelative, newStandalone, newRelative];

  it("a relying party not yet past landmark 1 gets the old landmark-relative certificate, not a standalone one", () => {
    const c = chooseCertificate(all, [taiFromDotted("32473.100.2.8.1")]);
    expect(c.chosen).toBe(oldRelative);
    expect(c.trace.map((t) => t.matched !== null)).toEqual([true, true, true, false]);
  });

  it("one that has landmark 3 moves to the new landmark-relative certificate, the newer of the two that match", () => {
    const c = chooseCertificate(all, [taiFromDotted("32473.100.2.8.3")]);
    expect(c.chosen).toBe(newRelative);
    expect(c.reason).toMatch(/of the 2 of that kind that match, the newest certificate's \(section 10\.4\)/);
  });

  it("a stale one sending the CA ID gets the new standalone certificate, and so does one that matches nothing, as the fallback", () => {
    expect(chooseCertificate(all, [ca]).chosen).toBe(newStandalone);
    expect(chooseCertificate(all, [taiFromDotted("2187.5")]).chosen).toBe(newStandalone);
    // The order does not depend on the order the candidates come in.
    expect(chooseCertificate([...all].reverse(), [taiFromDotted("32473.100.2.8.3")]).chosen).toBe(newRelative);
    expect([...all].sort(preferenceOrder)).toEqual([newRelative, oldRelative, newStandalone, oldStandalone]);
  });
});

describe("recovery, TAI -08 section 5.6", () => {
  const oldRelative = landmarkRelativeCandidate(ca, 8, 1, 0n);
  const newRelative = landmarkRelativeCandidate(ca, 8, 3, 10n);
  const both = [standaloneCandidate(ca, { index: 0n, fallback: false }), oldRelative, standaloneCandidate(ca, { index: 10n }), newRelative];
  const dotted = (ids: Uint8Array[] | null) => ids && ids.map(taiToDotted);

  it("the server lists, for a ClientHello with trust_anchors, each ID of its candidates once, in its order of preference", () => {
    expect(dotted(availableTrustAnchors(both, [ca]))).toEqual(["32473.100.1.8.3", "32473.100.1.8.1", "32473.100"]);
    // An empty list is still a trust_anchors extension (section 5.1 lets it be empty), so the server lists them too.
    expect(dotted(availableTrustAnchors(both, []))).toEqual(["32473.100.1.8.3", "32473.100.1.8.1", "32473.100"]);
    // With no trust_anchors in the ClientHello, or no candidate with an ID, it sends none: it MUST omit the extension.
    expect(availableTrustAnchors(both, null)).toBeNull();
    expect(availableTrustAnchors([{ kind: "standalone", properties: {}, fallback: true }], [ca])).toBeNull();
  });

  const available = [taiFromDotted("32473.100.1.8.3"), taiFromDotted("32473.100.1.8.1"), ca];

  it("after a connection error, the client takes the first ID in the server's order that it trusts, and asks for it alone", () => {
    const r = recover({ kind: "connection error", why: "" }, available, [ca, taiFromDotted("32473.100.1.8.1")]);
    expect(taiToDotted(r.retryWith!)).toBe("32473.100.1.8.1");
    expect(r.why).toBe("it takes 32473.100.1.8.1, the first ID in the server's list that it trusts");
  });

  it("after an untrusted certificate, the same; with no trust_anchors in EncryptedExtensions, or none it trusts, the error goes to the application", () => {
    expect(taiToDotted(recover({ kind: "untrusted certificate", why: "" }, available, [ca]).retryWith!)).toBe("32473.100");
    const none = recover({ kind: "untrusted certificate", why: "" }, null, [ca]);
    expect([none.retryWith, none.why]).toEqual([null, expect.stringMatching(/no trust_anchors extension, so the error goes to the application/)]);
    const untrusted = recover({ kind: "untrusted certificate", why: "" }, [taiFromDotted("32473.100.1.8.3")], [ca]);
    expect([untrusted.retryWith, untrusted.why]).toEqual([null, expect.stringMatching(/no ID there is one it trusts/)]);
  });

  it("does not select the ID of a trust anchor whose path it rejected for another reason, and needs nothing when it accepted", () => {
    const rejected = { kind: "rejected" as const, anchor: taiFromDotted("32473.100.1.8.1"), why: "it is outside its validity" };
    const r = recover(rejected, available, [ca, taiFromDotted("32473.100.1.8.1")]);
    expect(taiToDotted(r.retryWith!)).toBe("32473.100");
    expect(r.why).toMatch(/leaving out 32473\.100\.1\.8\.1, the trust anchor of the path it rejected/);
    const only = recover({ ...rejected, anchor: ca }, [ca], [ca]);
    expect([only.retryWith, only.why]).toEqual([null, expect.stringMatching(/the only ID there that it trusts, 32473\.100, is the trust anchor of the path it rejected/)]);
    expect(recover({ kind: "accepted" }, available, [ca]).retryWith).toBeNull();
  });

  it("the retry asks for the selected ID alone, and the same selection function answers it", () => {
    const retry = chooseCertificate(both, [taiFromDotted("32473.100.1.8.1")]);
    expect(retry.chosen).toBe(oldRelative);
    expect(retry.reason).toMatch(/matched by its trust anchor ID/);
  });
});
