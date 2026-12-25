/**
 * alternateCerts.ts against the draft's own test vectors, and its issuing side against its reading side and /ca's path
 * checks. The vectors' file marks no case as invalid: a case with no alternate certificate is either one that carries
 * none or one to refuse, which only the vectors' README tells apart, so the reason expected of each is named here.
 */
import { describe, expect, it } from "vitest";
import { alternatesOf, ecdsaParty, issueWithAlternate, MAX_ALTERNATES } from "./alternateCerts";
import { issue, KU, mlDsaParty, type Issuer } from "./build";
import { bitString, concat, context, decode, fromBase64, hex, integer, octetString, oid, seq, type DerNode } from "./der";
import { checkCertificatePath } from "./hierarchy";
import { CT_OID, ID_CE, OID } from "./oids";
import { u16vector } from "./tai";
import { readCertificate, type Certificate } from "./x509";
import { CASES } from "./vectors/turduckenDraft03AppendixB";

/** The 18 cases to refuse, each with the reason. */
const REFUSED: Record<string, RegExp> = {
  "invalid-outer-version-v2": /^the outer certificate is v2, not v3/,
  "invalid-outer-sigalg-mismatch": /signatureAlgorithm is not its TBSCertificate's signature field/,
  "invalid-outer-issuer-unique-id": /^the outer certificate has an issuerUniqueID or a subjectUniqueID/,
  "invalid-outer-subject-unique-id": /^the outer certificate has an issuerUniqueID or a subjectUniqueID/,
  "invalid-sct-not-last": /^the embedded SCT extension is not the final one/,
  "invalid-duplicate-sct-extension": /^two embedded SCT extensions/,
  "invalid-sct-extension-trailing-bytes": /bytes left after the element/,
  "invalid-sct-list-trailing-bytes": /bytes left after the SignedCertificateTimestampList/,
  "invalid-sct-empty-entry": /^a SerializedSCT is empty/,
  "invalid-sct-trailing-bytes": /bytes left after the alternate_issuer_info/,
  "invalid-altinfo-empty": /^an alternate_issuer_info is empty/,
  "invalid-altinfo-malformed-der": /^DER at byte \d+: length \d+ runs past the end/,
  "invalid-altinfo-trailing-bytes": /bytes left after the element/,
  "invalid-common-ext-count-negative": /^commonExtensionCount is -1,/,
  "invalid-common-ext-count-includes-sct": /^commonExtensionCount is (\d+), the outer certificate has \1 extensions/,
  "invalid-common-ext-count-too-large": /^commonExtensionCount is \d+, the outer certificate has \d+ extensions/,
  "forbidden-outer-san": /^subjectAltName among the outer certificate's issuer-specific extensions/,
  "forbidden-alt-san": /^subjectAltName among the alternate certificate's issuer-specific extensions/,
};

const AT = new Date("2026-12-25T00:00:00Z");
const DAY = 86_400_000;
let seed = 0;
/** Different bytes at every call, the same in every run. */
const random = (n: number) => { seed += 1; return Uint8Array.from({ length: n }, (_, i) => (seed * 31 + i * 7 + 1) & 0xff); };
const dates = { notBefore: new Date(AT.getTime() - DAY), notAfter: new Date(AT.getTime() + 30 * DAY) };
const caCertificate = async (ca: Issuer) => readCertificate(await issue({ subject: ca, issuer: ca, ca: true, usages: [KU.keyCertSign, KU.cRLSign],
  notBefore: new Date(AT.getTime() - 2 * DAY), notAfter: new Date(AT.getTime() + 300 * DAY), random }));

async function lab() {
  const outerCa = ecdsaParty("P-384", "Lab ECDSA root (simulated)", random);
  const mlDsaCa = mlDsaParty("ML-DSA-65", "Lab ML-DSA root (simulated)", random);
  const site = ecdsaParty("P-256", "www.lab.example", random);
  const made = await issueWithAlternate({ subject: site, outerIssuer: outerCa, alternateIssuer: mlDsaCa, dnsNames: ["www.lab.example"], ...dates, random });
  return { ...made, outerRoot: await caCertificate(outerCa), mlDsaRoot: await caCertificate(mlDsaCa) };
}
const failures = (root: Certificate, leaf: Certificate) => checkCertificatePath([root, leaf], AT).flat().filter((c) => !c.ok).map((c) => c.name);

/** `outer` with the extensions `change` makes of its own, unsigned: what rebuilds is not what validates. */
function withExtensions(outer: Certificate, change: (extensions: DerNode[]) => Uint8Array[]): Certificate {
  const [tbs, algorithm] = decode(outer.raw).children;
  const fields = tbs.children.map((f) => f.raw);
  const extensions = change(tbs.children[7].children[0].children);
  return readCertificate(seq(seq(...fields.slice(0, 7), context(3, seq(...extensions))), algorithm.raw, bitString(new Uint8Array(1))));
}
const sctExt = (...scts: Uint8Array[]) => seq(oid(CT_OID.sctList), octetString(octetString(u16vector(concat(...scts.map(u16vector))))));
/** The one alternate_issuer_info entry of a certificate issueWithAlternate made, and the DER of its AlternateIssuerInfo. */
function entryOf(outer: Certificate) {
  const sct = decode(outer.extensions.at(-1)!.value).value.subarray(4);
  return { sct, info: decode(sct.subarray(4)).children.map((f) => f.raw) };
}
const entry = (...info: Uint8Array[]) => concat(Uint8Array.of(0x3e, 0xa8), u16vector(seq(...info)));

describe("the draft's test vectors", () => {
  it("are 28: 10 to rebuild and 18 to refuse", () => {
    expect(CASES.length).toBe(28);
    expect(CASES.map((c) => c.id).filter((id) => /^(invalid|forbidden)-/.test(id)).sort()).toEqual(Object.keys(REFUSED).sort());
  });

  it.each(CASES.filter((c) => !REFUSED[c.id]))("$id: every alternate rebuilt byte for byte, none refused", ({ outer, alternates }) => {
    const found = alternatesOf(readCertificate(fromBase64(outer)));
    expect(found.refused).toEqual([]);
    expect(found.certificates.map((c) => hex(c.raw))).toEqual(alternates.map((a) => hex(fromBase64(a))));
  });

  it.each(CASES.filter((c) => REFUSED[c.id]))("$id: refused, for its reason", ({ id, outer }) => {
    const found = alternatesOf(readCertificate(fromBase64(outer)));
    expect(found.certificates).toEqual([]);
    expect(found.refused).toEqual([expect.stringMatching(REFUSED[id])]);
  });
});

describe("a certificate the lab issues", () => {
  it("carries an ML-DSA certificate for its own key, which is rebuilt as its CA signed it, and each passes the path checks under its own root alone", async () => {
    const { outer, alternate, outerRoot, mlDsaRoot } = await lab();
    const { certificates: [rebuilt], refused } = alternatesOf(outer);
    expect(refused).toEqual([]);
    expect(hex(rebuilt.raw)).toBe(hex(alternate.raw));
    expect(failures(outerRoot, outer)).toEqual([]);
    expect(failures(mlDsaRoot, rebuilt)).toEqual([]);
    expect(failures(mlDsaRoot, outer)).not.toEqual([]);
    expect(failures(outerRoot, rebuilt)).not.toEqual([]);
    for (const c of [outer, rebuilt]) {
      expect(c.extensions.filter((e) => e.critical).map((e) => e.oid)).toEqual([OID.basicConstraints, OID.keyUsage]);
    }
  });

  it("whose serial number is changed still gives an alternate, whose signature then does not verify: the binding names the outer certificate", async () => {
    const { outer, mlDsaRoot } = await lab();
    const [tbs, algorithm, signature] = decode(outer.raw).children;
    const [version, , ...rest] = tbs.children.map((f) => f.raw);
    const other = readCertificate(seq(seq(version, integer(outer.serial + 1n), ...rest), algorithm.raw, signature.raw));
    const { certificates: [rebuilt], refused } = alternatesOf(other);
    expect(refused).toEqual([]);
    expect(failures(mlDsaRoot, rebuilt)).toEqual([expect.stringMatching(/signature/)]);
  });

  it("gives its good alternate when another entry is refused, and no more than the limit", async () => {
    const { outer, alternate } = await lab();
    const { sct, info } = entryOf(outer);
    const bad = entry(info[0], info[1], info[2], integer(99), info[4], info[5]);
    const mixed = alternatesOf(withExtensions(outer, (e) => [...e.slice(0, -1).map((x) => x.raw), sctExt(bad, sct)]));
    expect(mixed.certificates.map((c) => hex(c.raw))).toEqual([hex(alternate.raw)]);
    expect(mixed.refused).toEqual([expect.stringMatching(/^commonExtensionCount is 99,/)]);

    const many = alternatesOf(withExtensions(outer, (e) => [...e.slice(0, -1).map((x) => x.raw), sctExt(...Array(MAX_ALTERNATES + 1).fill(sct))]));
    expect(many.certificates.length).toBe(MAX_ALTERNATES);
    expect(many.refused).toEqual([expect.stringMatching(/^9 alternates, of which the first 8/)]);
  });

  it.each([
    ["subjectDirectoryAttributes", `${ID_CE}.9`], ["nameConstraints", `${ID_CE}.30`], ["keyUsage", `${ID_CE}.15`],
    ["subjectKeyIdentifier", `${ID_CE}.14`], ["basicConstraints", `${ID_CE}.19`], ["extKeyUsage", `${ID_CE}.37`],
    ["subjectInfoAccess", "1.3.6.1.5.5.7.1.11"], ["CABFOrganizationIdentifier", "2.23.140.3.1"],
  ])("with %s as an issuer-specific extension of the alternate is refused", async (what, id) => {
    const { outer } = await lab();
    const { info } = entryOf(outer);
    const forbidden = entry(info[0], info[1], info[2], info[3], seq(seq(oid(id), octetString(seq()))), info[5]);
    const found = alternatesOf(withExtensions(outer, (e) => [...e.slice(0, -1).map((x) => x.raw), sctExt(forbidden)]));
    expect(found).toEqual({ certificates: [], refused: [`${what} among the alternate certificate's issuer-specific extensions (section 5.2)`] });
  });

  it("with an outer certificate binding that would not be the alternate's last extension is refused", async () => {
    const { outer } = await lab();
    const { info } = entryOf(outer);
    const nested = entry(info[0], info[1], info[2], info[3], seq(seq(oid(CT_OID.outerCertificateBinding), octetString(seq()))), info[5]);
    const found = alternatesOf(withExtensions(outer, (e) => [...e.slice(0, -1).map((x) => x.raw), sctExt(nested)]));
    expect(found).toEqual({ certificates: [], refused: [expect.stringMatching(/section 4\.3/)] });
  });

  it("without an embedded SCT list has no alternate and no reason: it is an ordinary certificate", async () => {
    const { outerRoot } = await lab();
    expect(alternatesOf(outerRoot)).toEqual({ certificates: [], refused: [] });
  });
});
