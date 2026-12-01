/**
 * The negative corpus of fixtures/negative-corpus-20261201/ (its README.md, checklist row 4.4h.19): 12 good
 * certificates, CRLs and requests made with the lab's builders, and 60 negatives, each one field of a good one
 * changed and re-signed with the same key (tools/negative-corpus/gen.ts).
 *
 * Each artifact is read and checked as /ca and /pki check their own: a certificate under its issuer's key, a CRL
 * for the composite end entity under the ML-DSA root, a request on its own. Every good one passes every check;
 * every negative fails at least one or is refused by the reader. lab-verdicts.json pins which checks fail for each,
 * so that a check that stops catching a negative, or starts failing a good artifact, shows here.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { checkRevocation, readCrl } from "./crl";
import { checkRequest, readRequest } from "./csr";
import { pemBlocks } from "./der";
import { checkCertificate, readCertificate } from "./x509";

const DIR = join(new URL(".", import.meta.url).pathname, "fixtures", "negative-corpus-20261201");
interface Entry { id: string; kind: "cert" | "crl" | "csr"; role: "good" | "neg"; issuer?: string; selfSigned?: boolean; rule: string }
const manifest = JSON.parse(readFileSync(join(DIR, "manifest.json"), "utf8")) as { madeAt: string; entries: Entry[] };
const verdicts = JSON.parse(readFileSync(join(DIR, "lab-verdicts.json"), "utf8")) as Record<string, string[]>;
const LABEL = { cert: "CERTIFICATE", crl: "X509 CRL", csr: "CERTIFICATE REQUEST" } as const;
const der = (kind: Entry["kind"], id: string) => pemBlocks(readFileSync(join(DIR, kind, `${id}.pem`), "utf8"), LABEL[kind])[0];
const at = new Date(new Date(manifest.madeAt).getTime() + 1000);

/** The names of the checks that fail, or "reader: ..." when the artifact cannot be read at all. */
function failing(e: Entry): string[] {
  try {
    if (e.kind === "cert") {
      const cert = readCertificate(der("cert", e.id));
      const key = e.selfSigned ? cert.publicKey : readCertificate(der("cert", e.issuer!)).publicKey;
      return checkCertificate(cert, key, at).filter((c) => !c.ok).map((c) => c.name);
    }
    if (e.kind === "crl") {
      return checkRevocation(readCrl(der("crl", e.id)), readCertificate(der("cert", "g-ee-comp-ec")), readCertificate(der("cert", "g-root-mldsa65")), at)
        .filter((c) => !c.ok).map((c) => c.name);
    }
    return checkRequest(readRequest(der("csr", e.id))).filter((c) => !c.ok).map((c) => c.name);
  } catch (err) {
    return [`reader: ${(err as Error).message}`];
  }
}

describe("the negative corpus, read by the lab's checks", () => {
  it("is 12 good artifacts and 60 negatives, each with the rule it breaks", () => {
    const count = (role: Entry["role"], kind: Entry["kind"]) => manifest.entries.filter((e) => e.role === role && e.kind === kind).length;
    expect([count("good", "cert"), count("good", "crl"), count("good", "csr")]).toEqual([9, 1, 2]);
    expect([count("neg", "cert"), count("neg", "crl"), count("neg", "csr")]).toEqual([46, 7, 7]);
    expect(manifest.entries.filter((e) => e.role === "neg" && !e.rule)).toEqual([]);
    expect(Object.keys(verdicts).sort()).toEqual(manifest.entries.map((e) => e.id).sort());
  });

  it.each(manifest.entries.filter((e) => e.role === "good").map((e) => [e.id, e] as const))("good %s passes every check", (_, e) => {
    expect(failing(e)).toEqual([]);
  });

  it.each(manifest.entries.filter((e) => e.role === "neg").map((e) => [e.id, e] as const))("negative %s fails what lab-verdicts.json says", (id, e) => {
    const got = failing(e);
    expect(got.length).toBeGreaterThan(0);
    expect(got).toEqual(verdicts[id]);
  });
});
