/**
 * /ca's OCSP section (OcspSection.tsx, checklist row 4.4h.79) as the server renders it, and the words it puts on each
 * outcome: what it says it does and from which RFCs, a button for each breakage; the outcome sentence for a good
 * answer, a refused one with the check it expected, and a responder's refusal; and the facts it lists.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { makeMlDsaHierarchy } from "../lib/pki/hierarchy";
import { OCSP_TAMPERS, runOcsp } from "../lib/pki/ocspScenario";
import OcspSection, { ocspFacts, ocspOutcome } from "./OcspSection";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`ocsp section/${label}/${n++}`), { dkLen: len });
}
const shown = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");
const AT = new Date(Date.UTC(2026, 11, 6, 12));
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("hierarchy"));
const LATER = new Date(h.madeAt.getTime() + 60_000);

describe("the section, as it opens", () => {
  const page = shown(renderToStaticMarkup(createElement(OcspSection, { h, narrow: false, onLog: () => {} })));

  it("says what it does, from which RFCs, and that the responder is a model", () => {
    for (const s of ["RFC 6960", "RFC 9919", "RFC 9654", "RFC 9881", "id-kp-OCSPSigning", "id-pkix-ocsp-nocheck", "byKey",
      "section 3.2", "Authorized Responders, under section 4.2.2", "The responder is a model in this tab", "OpenSSL 4.1.1", "row 4.4h.80"]) expect(page).toContain(s);
    expect(page).toContain("Working: asking the OCSP responder.");
  });

  it("offers each signer, each breakage, and putting it back", () => {
    expect(page).toContain("The issuing CA itself");
    expect(page).toContain("A delegated responder (id-kp-OCSPSigning, id-pkix-ocsp-nocheck)");
    for (const t of OCSP_TAMPERS) expect(page).toContain(t.label);
    expect(page).toContain("Put the OCSP exchange back");
  });
});

describe("the words on each outcome", () => {
  it("a good answer from the delegate", async () => {
    const r = await runOcsp(h, "delegate", seeded("good"), LATER);
    const o = ocspOutcome(r);
    expect(o).toEqual({ accepted: true, text: `The client takes the answer: the end entity's certificate is good, signed by a delegate the issuing CA certified, ${r.checks.length} checks passing.` });
    const facts = Object.fromEntries(ocspFacts(r));
    expect(facts.Nonce).toBe("32 octets");
    expect(facts["Nonce echoed"]).toBe("32 octets");
    expect(facts.CertID).toMatch(/^SHA-256 of the issuer's name and key, serial [0-9a-f]+$/);
    expect(facts["Signed by"]).toBe("a delegate, Lab OCSP responder (simulated), its certificate in certs");
    expect(facts.ResponderID).toMatch(/^byKey [0-9a-f]{40} \(SHA-1 of the signer's key\)$/);
  });

  it.each(OCSP_TAMPERS.map((t) => [t.id, t] as const))("%s", async (id, t) => {
    const o = ocspOutcome(await runOcsp(h, "ca", seeded(`broken ${id}`), LATER, id));
    expect(o.accepted).toBe(false);
    expect(o.text.endsWith(` (expected: ${t.check})`)).toBe(true);
    if (id === "nonce-129") expect(o.text).toMatch(/^The responder answers malformedRequest, nothing signed/);
    else if (id === "other-issuer") expect(o.text).toMatch(/^The responder answers unauthorized, nothing signed/);
    else expect(o.text).toMatch(new RegExp(`^The client refuses the answer: ${t.check.replace(/[()]/g, "\\$&")}: `));
  });
});
