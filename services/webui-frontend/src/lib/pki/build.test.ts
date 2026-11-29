/**
 * The chain /pki makes passes every check, and each way the page breaks it fails
 * exactly the checks it names, and nothing on the root.
 */
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { decode, fromBase64 } from "./der";
import {
  asn1Rows, authorityKeyId, checkChain, keyIdentifier, makeChain, SET_NAMES, subjectKeyId, TAMPERS, tamper,
} from "./build";
import { CERTIFICATES } from "./vectors/rfc9881AppendixC";

/** A repeatable stand-in for crypto.getRandomValues. */
function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`${label}/${n++}`), { dkLen: len });
}
const AT = new Date(Date.UTC(2026, 10, 29, 12));
const failed = (reports: ReturnType<typeof checkChain>) =>
  Object.fromEntries(reports.map((r) => [r.which, r.checks.filter((c) => !c.ok).map((c) => c.name)]));

describe.each(SET_NAMES.flatMap((r) => SET_NAMES.map((l) => [r, l] as const)))("a %s root over a %s end entity", (root, leaf) => {
  const chain = makeChain(root, leaf, AT, seeded(`${root}-${leaf}`));

  it("passes every check, at the time it was made", () => {
    expect(failed(checkChain(chain.root.cert, chain.leaf.cert, chain.madeAt))).toEqual({ root: [], "end entity": [] });
  });

  it("uses the parameter sets asked for", () => {
    expect(chain.root.set.name).toBe(root);
    expect(chain.leaf.set.name).toBe(leaf);
    expect(chain.leaf.cert.signature.length).toBe(chain.root.set.sigBytes);
    expect(chain.leaf.cert.publicKey.length).toBe(chain.leaf.set.pkBytes);
  });
});

describe("the chain's links", () => {
  const chain = makeChain("ML-DSA-65", "ML-DSA-44", AT, seeded("links"));

  it("names keys by RFC 7093 method 1, and links the end entity to the root by them", () => {
    expect(keyIdentifier(chain.root.publicKey)).toEqual(sha256(chain.root.publicKey).subarray(0, 20));
    expect(subjectKeyId(chain.root.cert)).toEqual(keyIdentifier(chain.root.publicKey));
    expect(authorityKeyId(chain.leaf.cert)).toEqual(subjectKeyId(chain.root.cert));
    expect(authorityKeyId(chain.root.cert)).toBeUndefined();
  });

  it("dates the root for a year and the end entity for thirty days, from a minute before", () => {
    expect(chain.root.cert.notBefore.getTime()).toBe(AT.getTime() - 60_000);
    expect(chain.root.cert.notAfter.getTime() - AT.getTime()).toBe(365 * 86_400_000);
    expect(chain.leaf.cert.notAfter.getTime() - AT.getTime()).toBe(30 * 86_400_000);
  });

  it("is DER that reads back whole", () => {
    for (const der of [chain.root.der, chain.leaf.der]) expect(decode(der).raw.length).toBe(der.length);
  });
});

describe("each way of breaking it fails exactly what it says", () => {
  const chain = makeChain("ML-DSA-65", "ML-DSA-44", AT, seeded("tamper"));

  it.each(TAMPERS.map((t) => [t.id, t] as const))("%s", (id, t) => {
    const broken = tamper(chain, id, seeded(`tamper-${id}`));
    const result = failed(checkChain(chain.root.cert, broken.leaf, broken.at, broken.issuerKey));
    expect(result.root).toEqual([]);
    expect(result["end entity"]).toEqual([...t.expect]);
    expect(broken.what.length).toBeGreaterThan(0);
  });

  it("leaves the chain it was given unchanged", () => {
    const before = chain.leaf.der.slice();
    for (const t of TAMPERS) tamper(chain, t.id, seeded("again"));
    expect(chain.leaf.der).toEqual(before);
  });
});

describe("the ASN.1 rows", () => {
  const rfc = fromBase64(CERTIFICATES["ML-DSA-44"]);
  const rows = asn1Rows(rfc);

  it("start at the certificate's SEQUENCE and go depth first, in byte order", () => {
    expect(rows[0]).toMatchObject({ depth: 0, offset: 0, tag: "SEQUENCE", value: "3 elements" });
    for (let i = 1; i < rows.length; i++) expect(rows[i].offset).toBeGreaterThan(rows[i - 1].offset);
  });

  it("name the algorithm, the subject and the times as RFC 9881's example has them", () => {
    expect(rows.some((r) => r.value === "2.16.840.1.101.3.4.3.17 (id-ml-dsa-44)")).toBe(true);
    expect(rows.some((r) => r.value === '"LAMPS WG"')).toBe(true);
    expect(rows.some((r) => r.tag === "UTCTime" && r.value === "2020-02-03T04:32:10.000Z")).toBe(true);
  });

  it("account for every byte: header plus contents of the top row is the certificate", () => {
    expect(rows[0].header + rows[0].length).toBe(rfc.length);
  });
});
