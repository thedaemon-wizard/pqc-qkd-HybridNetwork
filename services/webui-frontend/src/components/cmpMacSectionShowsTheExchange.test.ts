/**
 * /ca's section for a first certificate by CMP protected with PBMAC1 (CmpMacSection.tsx, checklist row 4.4h.101) as
 * the server renders it, and the words it puts on each outcome: what it says it does and from which RFCs, that both
 * parties are in the tab and the secret is a published lab value, a control for each choice and a button for each
 * breakage; the outcome sentence for a published certificate and for each breakage, with what was expected; and the
 * lines it shows of the request's protection.
 */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { shake256 } from "@noble/hashes/sha3.js";
import { CMP_MAC_TAMPERS, DEFAULT_ITERATIONS, labCmpSecret, PBMAC1_POLICY, runCmpMac } from "../lib/pki/cmpMac";
import { makeMlDsaHierarchy } from "../lib/pki/hierarchy";
import CmpMacSection, { cmpMacFacts, cmpMacOutcome, ITERATION_CHOICES } from "./CmpMacSection";

function seeded(label: string) {
  let n = 0;
  return (len: number) => shake256(new TextEncoder().encode(`cmp mac section/${label}/${n++}`), { dkLen: len });
}
const shown = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");
const AT = new Date(Date.UTC(2026, 11, 13, 12));
const h = makeMlDsaHierarchy(["ML-DSA-87", "ML-DSA-65", "ML-DSA-65", "ML-DSA-44"], AT, seeded("hierarchy"));
const LATER = new Date(h.madeAt.getTime() + 60_000);

describe("the section, as it opens", () => {
  const html = renderToStaticMarkup(createElement(CmpMacSection, { h, narrow: false, onLog: () => {} }));
  const page = shown(html);

  it("says what it does and from which RFCs, and where it leaves RFC 9810 Appendix C.4", () => {
    for (const s of ["PBMAC1 (RFC 8018 section 7.1)", "RFC 9481 section 6.1.2 gives CMP and section 7.1 makes mandatory",
      "RFC 9810 Appendix C.4, the basic authenticated scheme", "a signature over the request (section 5.2.8 on POPOSigningKey)",
      "the reference number as senderKID, and no certificate of the sender (RFC 9483 section 4.1.5)",
      "Appendix C.4 assumes the end entity can authenticate the CA's signature by other means. This one cannot",
      "which it may trust because the MAC covers it (section 5.3.2)"]) expect(page).toContain(s);
    expect(page).toContain("Working: running the PBMAC1 exchange.");
  });

  it("says, in a note above its controls, that both parties run in the tab and the secret is a published lab value, and prints it", () => {
    const note = html.slice(html.indexOf('<div role="note"'), html.indexOf("</div>", html.indexOf('<div role="note"')));
    const lab = labCmpSecret();
    expect(shown(note)).toMatch(/^ Modelled in your browser\. Both parties run in this tab and nothing is sent\. The shared secret is a lab value, published here and so no secret:/);
    expect(note).toContain(`<code>${lab.reference}</code>`);
    expect(note).toContain(`<code>${lab.text}</code>`);
    expect(shown(note)).toContain("It protects nothing. A real one comes from a random number generator");
    expect(html.indexOf('<div role="note"')).toBeLessThan(html.indexOf("<select"));
  });

  it("says which of its limits are RFC 8018's recommendations and which are its own, and that RFC 9481 sets none", () => {
    expect(page).toContain("RFC 9481 sets no minimum for PBMAC1's parameters.");
    expect(page).toContain("a salt of at least 8 octets and at least 1,000 iterations, which RFC 8018 sections 4.1 and 4.2 recommend and do not require");
    expect(page).toContain("at most 1,000,000 iterations, so that a message nobody has authenticated cannot keep a party computing");
    expect(page).toContain("The last two are this lab's own.");
    expect(page).not.toMatch(/RFC 9481 (requires|says .* MUST)/);
  });

  it("offers each set, hash and iteration count, each breakage, and putting it back, every select free to shrink on a phone", () => {
    for (const v of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SHA-256", "SHA-384", "SHA-512", ...ITERATION_CHOICES.map(String)]) expect(html).toContain(`<option value="${v}"`);
    expect(ITERATION_CHOICES).toEqual([PBMAC1_POLICY.minIterations, DEFAULT_ITERATIONS, 100_000]);
    for (const t of CMP_MAC_TAMPERS) expect(page).toContain(t.label);
    expect(page).toContain("Put the PBMAC1 exchange back");
    const selects = html.match(/<select [^>]*>/g)!;
    expect(selects).toHaveLength(3);
    for (const s of selects) expect(s).toMatch(/style="min-width:0;max-width:100%"/);
  });

  it("says what each breakage does and why, PasswordBasedMac and the weak parameters among them, and what CI holds", () => {
    for (const s of ["answers badMessageCheck, RFC 9810's failInfo for an integrity check that failed",
      "A reference number the CA does not know gets the same answer (RFC 9483 section 3.5), and no MAC is computed for it",
      "carries a correct MAC of the older kind; this CA takes PBMAC1 alone, which RFC 9481 section 7.1 recommends over it, and answers badAlg without computing it",
      "is under what RFC 8018 recommends, and this CA answers badAlg; neither is a rule of RFC 9481",
      "which RFC 9810 section 5.3.21 has a CA sign; the end entity, holding no trust anchor yet, cannot check whose signature it is, and stops either way",
      "an ip that rejects, badPOP, still MAC-protected (RFC 9483 section 3.6.2)",
      "Bouncy Castle 1.87 verifies the PBMAC1 of every message this code makes", "row 4.4h.102",
      "OpenSSL 4.1.1's cmp client, given the secret, protects its request with PasswordBasedMac", "row 4.4h.103"]) expect(page).toContain(s);
  });

  it("without the hierarchy's CA certificates it runs nothing and says why", () => {
    const broken = { ...h, broken: "path-length" as const };
    const text = shown(renderToStaticMarkup(createElement(CmpMacSection, { h: broken, narrow: true, onLog: () => {} })));
    expect(text).toContain("Put the hierarchy back, on the first tab, to run the PBMAC1 exchange");
  });
});

describe("the words on each outcome", () => {
  it("a published certificate", async () => {
    const r = await runCmpMac(h, seeded("good"), LATER);
    expect(cmpMacOutcome(r)).toEqual({ ok: true, text: `The CA published the ML-DSA-65 certificate after a good certConf: 4 messages, each protected with PBMAC1, ${r.checks.length} checks, `
      + "all passing. The end entity, which held no certificate, now holds one, and trusts the root it received in caPubs, which the MAC covered." });
  });

  it.each(CMP_MAC_TAMPERS.map((t) => [t.id, t] as const))("%s", async (id, t) => {
    const o = cmpMacOutcome(await runCmpMac(h, seeded(`broken ${id}`), LATER, id));
    expect(o.ok).toBe(false);
    if (t.failInfo && id !== "pop") {
      expect(o.text).toMatch(new RegExp(`^The issuing CA stopped at the ir: .*\\. It answered with an error message it signed, failInfo ${t.failInfo}; the end entity, `
        + "which holds no trust anchor to check that signature with, stopped there\\. The CA issued nothing\\. "
        + `\\(expected: the issuing CA stops at the ir, failInfo ${t.failInfo}\\)$`));
    } else if (id === "pop") {
      expect(o.text).toMatch(/^The issuing CA refused the request: proof of possession: .*\. It answered with an ip that rejects, failInfo badPOP, protected with PBMAC1, and issued nothing; the end entity sent no certConf\. \(expected: the issuing CA stops at the ir, failInfo badPOP\)$/);
    } else {
      expect(o.text).toBe("The end entity stopped at the ip: the MAC verifies with the shared secret. It took no certificate, and the CA did not publish the one it issued. "
        + "(expected: the end entity stops at the ip)");
    }
  });
});

describe("the lines it shows of the request's protection", () => {
  it("name the sender, the reference, PBMAC1 with its parameters, the salt, the MAC's length and that no certificate is sent", async () => {
    const r = await runCmpMac(h, seeded("facts"), LATER, undefined, { hash: "SHA-512", iterations: 1_000 });
    const facts = Object.fromEntries(cmpMacFacts(r));
    expect(facts.sender).toBe("pqcqkd-lab-device-0001, a commonName alone (RFC 9483 section 4.1.5)");
    expect(facts.senderKID).toBe("pqcqkd-lab-device-0001, the reference number (22 octets)");
    expect(facts.protectionAlg).toBe("PBMAC1: PBKDF2 with HMAC-SHA-512, 16 octets of salt, 1000 iterations and a key of 64 octets; HMAC-SHA-512");
    expect(facts.salt).toMatch(/^[0-9a-f]{32} \(16 octets, new for each exchange\)$/);
    expect(facts.protection).toMatch(/^64 octets, over the \d+-byte DER of header and body$/);
    expect(facts.extraCerts).toBe("none: the end entity has no certificate to send");
  });

  it("for a request protected the older way, name PasswordBasedMac and its salt", async () => {
    const facts = Object.fromEntries(cmpMacFacts(await runCmpMac(h, seeded("facts pbm"), LATER, "password-based-mac")));
    expect(facts.protectionAlg).toBe("PasswordBasedMac: SHA-256 as the one-way function, 10000 times, 16 octets of salt; HMAC-SHA-256");
    expect(facts.salt).toMatch(/^[0-9a-f]{32} \(16 octets\)$/);
  });
});
