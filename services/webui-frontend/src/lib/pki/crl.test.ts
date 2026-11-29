/**
 * The issuing CA's CRL (RFC 5280 section 5) as /ca publishes it, read back and checked as
 * section 6.3.3 checks one; each change to it fails only the check it names; and a CRL
 * OpenSSL 3.5.8 made with ML-DSA-65 on 2026-11-29 (fixtures/openssl-3.5.8-crl*.pem, an
 * end entity revoked for keyCompromise) reads back and passes every check but "not
 * revoked".
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { type MlDsaParty } from "./build";
import {
  checkRevocation, CRL_CHECK, KEY_COMPROMISE, readCrl, REASON, signedCrl, SUPERSEDED, tbsCertList, type CrlContent,
} from "./crl";
import { decode, hex, oid, pemBlocks, seq, TAG, time, integer } from "./der";
import { makeMlDsaHierarchy } from "./hierarchy";
import { ML_DSA } from "./mldsaKeys";
import { OID } from "./oids";
import { readCertificate } from "./x509";

const HERE = new URL(".", import.meta.url).pathname;
const AT = new Date(Date.UTC(2026, 10, 29, 12));
const LATER = new Date(AT.getTime() + 60_000);

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`crl/${label}/${n++}`), { dkLen: len });
}

const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("tiers"));
const issuing = h.tiers[2];
const endEntity = h.tiers[3].cert!;
const party = issuing.party as MlDsaParty;
const failing = (checks: { name: string; ok: boolean }[]) => checks.filter((c) => !c.ok).map((c) => c.name);

/** The content /ca publishes, to vary one field at a time. */
const base = (): CrlContent => ({
  algOid: party.alg.oid, issuerName: party.name, issuerKeyId: party.keyId, thisUpdate: h.madeAt,
  nextUpdate: new Date(h.madeAt.getTime() + 7 * 86_400_000), number: 2n, revoked: [],
});
const crlOf = (c: CrlContent) => readCrl(signedCrl(tbsCertList(c), c.algOid, party.signNow(tbsCertList(c))));
const checked = (c: CrlContent, lastSeen?: bigint) => checkRevocation(crlOf(c), endEntity, issuing.cert!, LATER, lastSeen);

describe("the issuing CA's CRL", () => {
  it("reads back: v2, its number, the issuer's key identifier, and one earlier end entity revoked as superseded", () => {
    const list = h.crl!.list;
    expect([list.version, list.number, hex(list.authorityKeyId!)]).toEqual([2, 2n, hex(party.keyId)]);
    expect(list.revoked.map((r) => [r.reason, r.revocationDate.getTime()])).toEqual([[SUPERSEDED, h.madeAt.getTime() - 60_000]]);
    expect([list.thisUpdate.getTime(), list.nextUpdate!.getTime() - list.thisUpdate.getTime()]).toEqual([h.madeAt.getTime(), 7 * 86_400_000]);
    expect(h.crl!.lastSeen).toBe(1n);
  });

  it("is laid out as RFC 5280 section 5.1 says: an untagged v2, the extensions in [0] and not critical, the reason ENUMERATED", () => {
    const tbs = decode(h.crl!.list.tbs).children;
    expect(tbs[0].tag).toBe(TAG.INTEGER);
    expect(tbs[0].value).toEqual(Uint8Array.of(1));
    expect(tbs.map((n) => n.tag)).toEqual([TAG.INTEGER, TAG.SEQUENCE, TAG.SEQUENCE, TAG.UTCTime, TAG.UTCTime, TAG.SEQUENCE, 0xa0]);
    const extensions = tbs[6].children[0].children;
    expect(extensions.map((e) => e.children.length)).toEqual([2, 2]); // no criticality flag: both are non-critical
    const entryExtension = tbs[5].children[0].children[2].children[0];
    expect(decode(entryExtension.children[1].value).tag).toBe(TAG.ENUMERATED);
  });

  it("leaves revokedCertificates out when nothing is revoked (section 5.1.2)", () => {
    expect(decode(tbsCertList(base())).children.map((n) => n.tag)).toEqual(
      [TAG.INTEGER, TAG.SEQUENCE, TAG.SEQUENCE, TAG.UTCTime, TAG.UTCTime, 0xa0]);
  });

  it("passes every check for the end entity, which is not on it", () => {
    expect(failing(checkRevocation(h.crl!.list, endEntity, issuing.cert!, LATER, h.crl!.lastSeen))).toEqual([]);
  });

  it("carries each reason code of section 5.3.1 back as it was written", () => {
    const codes = Object.keys(REASON).map(Number);
    const revoked = codes.map((reason, i) => ({ serial: BigInt(100 + i), revocationDate: AT, reason }));
    expect(crlOf({ ...base(), revoked }).revoked.map((r) => r.reason)).toEqual(codes);
    expect(codes).not.toContain(7);
  });
});

describe("each change to the CRL fails only the check it names", () => {
  it("the end entity on the list: not revoked, with its date and reason", () => {
    const checks = checked({ ...base(), revoked: [{ serial: endEntity.serial, revocationDate: AT, reason: KEY_COMPROMISE }] }, 1n);
    expect(failing(checks)).toEqual([CRL_CHECK.notRevoked]);
    expect(checks.find((c) => c.name === CRL_CHECK.notRevoked)!.detail).toContain("reason keyCompromise");
  });

  it("past its nextUpdate, or before its thisUpdate: current", () => {
    expect(failing(checked({ ...base(), thisUpdate: new Date(AT.getTime() - 86_400_000), nextUpdate: AT }, 1n))).toEqual([CRL_CHECK.current]);
    expect(failing(checked({ ...base(), thisUpdate: new Date(LATER.getTime() + 1000) }, 1n))).toEqual([CRL_CHECK.current]);
  });

  it("a number that does not increase on the one last seen: increases; with none seen before, it passes", () => {
    expect(failing(checked({ ...base(), number: 1n }, 1n))).toEqual([CRL_CHECK.increases]);
    expect(failing(checked({ ...base(), number: 1n }))).toEqual([]);
  });

  it("another issuer's name, or another key identifier: issued by the certificate's issuer", () => {
    expect(failing(checked({ ...base(), issuerName: h.tiers[1].party.name }, 1n))).toEqual([CRL_CHECK.issuer]);
    expect(failing(checked({ ...base(), issuerKeyId: h.tiers[1].party.keyId }, 1n))).toEqual([CRL_CHECK.issuer]);
  });

  it("an inner algorithm other than the outer one: the signature algorithm is the same inside and outside", () => {
    const content = base();
    const other = Object.values(ML_DSA).find((s) => s.oid !== content.algOid)!.oid;
    const tbs = tbsCertList({ ...content, algOid: other });
    const crl = readCrl(signedCrl(tbs, content.algOid, party.signNow(tbs)));
    expect(failing(checkRevocation(crl, endEntity, issuing.cert!, LATER, 1n))).toEqual([CRL_CHECK.sameAlgorithm]);
  });

  it("a v1 list with no extensions: v2 with a CRL number and the key identifier", () => {
    const c = base();
    const tbs = seq(seq(oid(c.algOid)), c.issuerName, time(c.thisUpdate), time(c.nextUpdate));
    const crl = readCrl(signedCrl(tbs, c.algOid, party.signNow(tbs)));
    expect(crl.version).toBe(1);
    // Without the key identifier the issuer check cannot match either: RFC 5280 section 5.2.1 makes it a MUST.
    expect(failing(checkRevocation(crl, endEntity, issuing.cert!, LATER))).toEqual([CRL_CHECK.form, CRL_CHECK.issuer]);
  });

  it("a CRL number of 20 octets reads back (section 5.2.3 allows up to 20)", () => {
    const big = (1n << 159n) - 1n;
    expect(crlOf({ ...base(), number: big }).number).toBe(big);
    expect(integer(big).length).toBe(22);
  });
});

describe("a CRL OpenSSL 3.5.8 made with ML-DSA-65", () => {
  const pem = (name: string) => pemBlocks(readFileSync(join(HERE, "fixtures", name), "utf8"), name.endsWith("crl.pem") ? "X509 CRL" : "CERTIFICATE")[0];
  const issuer = readCertificate(pem("openssl-3.5.8-crl-issuer.pem"));
  const revoked = readCertificate(pem("openssl-3.5.8-crl-revoked.pem"));
  const crl = readCrl(pem("openssl-3.5.8-crl.pem"));

  it("reads back: v2, its number, its key identifier and the revoked end entity's serial and reason", () => {
    expect([crl.version, crl.number]).toEqual([2, 5n]);
    expect(crl.revoked.map((r) => [r.serial, r.reason])).toEqual([[revoked.serial, KEY_COMPROMISE]]);
    expect(issuer.extensions.some((e) => e.oid === OID.keyUsage)).toBe(true);
  });

  it("passes every check of /ca but the one that finds the end entity revoked", () => {
    const at = new Date(crl.thisUpdate.getTime() + 60_000);
    expect(failing(checkRevocation(crl, revoked, issuer, at))).toEqual([CRL_CHECK.notRevoked]);
  });
});
