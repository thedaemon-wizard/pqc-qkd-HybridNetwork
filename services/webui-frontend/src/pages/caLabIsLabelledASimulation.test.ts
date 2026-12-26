/**
 * /ca says what it is before anything is shown, makes no request of its own, loads
 * no RFC vectors, renders a hierarchy and the issuing CA's CRL whose every check passes
 * on its first render, offers each way of breaking them, and claims nothing its code does
 * not show.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import { CA_TABS, queryForTab } from "../lib/labMap";
import CaLab from "./CaLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("CaLab.tsx");
const LIB = ["hierarchy.ts", "csr.ts"].map((f) => read(`../lib/pki/${f}`))
  .concat(["../lib/replay/replay.ts", "../lib/replay/caSteps.ts", "../lib/replay/flow.ts", "../components/replay/useReplay.ts",
    "../components/replay/ReplayControls.tsx", "../components/replay/FlowSvg.tsx", "../lib/pki/cmp.ts", "../lib/pki/cms.ts",
    "../lib/pki/mlkemKeys.ts", "../lib/replay/cmpSteps.ts", "../components/replay/SequenceSvg.tsx",
    "../components/MtcSection.tsx", "../lib/pki/mtcScenario.ts", "../lib/pki/mtcCa.ts", "../lib/pki/mtcCert.ts", "../lib/pki/mtcLandmarks.ts",
    "../lib/pki/mtcSelect.ts", "../lib/pki/mtcTree.ts", "../lib/pki/mtcVerify.ts", "../lib/pki/tai.ts",
    "../components/TokenCaSection.tsx", "../components/TrustFreshnessPanel.tsx", "../lib/pki/trustFreshness.ts", "../lib/pki/pkcs11Model.ts", "../lib/pki/pkcs11Script.ts", "../lib/replay/tokenSteps.ts",
    "../components/LdpSection.tsx", "../lib/pki/mtcLdp.ts", "../lib/pki/mtcLdpScenario.ts",
    "../components/CmpMacSection.tsx", "../lib/pki/cmpMac.ts", "../lib/replay/cmpMacSteps.ts"].map(read));
const MTC = read("../components/MtcSection.tsx");
const TOKEN = read("../components/TokenCaSection.tsx");
const CMP_MAC = read("../components/CmpMacSection.tsx");
const APP = read("../App.tsx");
const markup = (address = "/ca") => renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [address] }, createElement(CaLab)));
const shown = () => markup().replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"')
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above every control", () => {
    expect(banner).toMatch(/<b>Simulation, not the running stack\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("Make a new hierarchy"));
  });

  it("says the keys are made here, kept nowhere, used by nothing in the testbed, and what the checks leave out", () => {
    expect(banner).toMatch(/are not kept, sent or used by the testbed/);
    expect(banner).toMatch(/without policies or name constraints/);
    expect(banner).toMatch(/validity inside the issuer&apos;s is a CA practice, not an RFC 5280 rule/);
    expect(banner).toMatch(/The issuing CA&apos;s CRL is checked as RFC 5280 section 6\.3\.3 checks a complete CRL/);
    expect(banner).toMatch(/without OCSP, delta CRLs or distribution points/);
    expect(banner).toMatch(/whether a CRL number increases on the last one seen is this page&apos;s own check/);
  });
});

describe("the tabs", () => {
  /** Every section of the page, under the tab that draws it: a new one, or one that moves, is named here. */
  const SECTIONS: Record<string, string[]> = {
    hierarchy: ["Make a hierarchy", "The hierarchy, step by step", "Root CA (self-signed)", "Intermediate CA", "Issuing CA", "End entity",
      "The issuing CA's CRL", "Certificate status by OCSP, signed with ML-DSA", "Break the OCSP exchange", "The path, checked from the root down", "Break it"],
    cmp: ["An ML-KEM certificate, by CMP", "Break the exchange", "A first certificate by CMP, the request protected with PBMAC1", "Break the PBMAC1 exchange"],
    acme: ["An ML-DSA certificate, by ACME", "Break the ACME exchange"],
    token: ["The issuing CA's key in a PKCS#11 token, a model", "Ask the token for what it must refuse"],
    mtc: ["Merkle Tree Certificates, a model", "Break the site's certificate", "The log's checkpoint as a signed note",
      "How stale relying parties get: a population model", "Landmark Distribution Points, a model", "Break the exchange with the LDP"],
    lists: ["Beside Japan's CRYPTREC Ciphers List, Table 2", "What this page made as a CBOM (CycloneDX 1.7)"],
  };
  const addressOf = (id: string) => (id === "hierarchy" ? "/ca" : `/ca?tab=${id}`);
  const drawn = (address: string) => markup(address).split('<div role="tabpanel"').slice(1).map((p) => ({
    id: /id="ca-panel-(\w+)"/.exec(p)![1], hidden: / hidden=""/.test(p.slice(0, p.indexOf(">"))),
    titles: [...p.matchAll(/<h3[^>]*>(.*?)<\/h3>/g)].map((m) => m[1].replace(/&#x27;/g, "'")),
  }));

  it.each(CA_TABS.map((t) => t.id))("%s opens at its address, every section in its tab, and the closed tabs are kept but hidden", (id) => {
    const panels = drawn(addressOf(id));
    // Mounted, all six: the JSON export and the CBOM hold what each made, and a reader's choices are there on return.
    expect(Object.fromEntries(panels.map((p) => [p.id, p.titles]))).toEqual(SECTIONS);
    expect(panels.map((p) => p.id)).toEqual(CA_TABS.map((t) => t.id));
    expect(panels.filter((p) => !p.hidden).map((p) => p.id)).toEqual([id]);
    const tabs = [...markup(addressOf(id)).matchAll(/<button\b([^>]*role="tab"[^>]*)>/g)].map((m) => m[1]);
    expect(tabs.map((t) => t.includes('aria-selected="true"'))).toEqual(CA_TABS.map((t) => t.id === id));
    expect(tabs.map((t) => t.includes('tabindex="0"'))).toEqual(CA_TABS.map((t) => t.id === id));
  });

  it("open the first for a query that names none, and keep the rest of the query", () => {
    for (const q of ["?tab=", "?tab=logs", "?seed=7"]) expect(drawn(`/ca${q}`).find((p) => !p.hidden)?.id, q).toBe("hierarchy");
    expect(`${queryForTab(CA_TABS, new URLSearchParams("seed=7&tab=cmp"), CA_TABS[2])}`).toBe("seed=7&tab=acme");
  });

  it("have the introduction, the label, the exports and which hierarchy they use above them, on every tab", () => {
    for (const { id } of CA_TABS) {
      const above = markup(addressOf(id)).split('role="tablist"')[0];
      for (const s of ["CA Lab (a three-tier CA", "Simulation, not the running stack.", "Save artefact:", "This hierarchy: root ML-DSA-87"]) {
        expect(above, id).toContain(s);
      }
    }
  });

  it("save a PNG of the open tab, its figure where it draws one, and offer WebM and GIF only there", () => {
    expect(markup("/ca")).toContain("WebM (HQ)");
    expect(markup("/ca?tab=mtc")).not.toContain("WebM (HQ)");
    expect(markup("/ca?tab=lists")).not.toContain("WebM (HQ)");
    const figures = [...PAGE.matchAll(/(\w+): (?:\w+ && )?"#(ca-[\w-]+)"/g)].map((m) => [m[1], m[2]]);
    expect(figures).toEqual([["hierarchy", "ca-flow"], ["cmp", "ca-cmp"], ["acme", "ca-acme"], ["token", "ca-token"]]);
  });

  it("fold away the long tables of checks, and say what came of them above", () => {
    const page = shown();
    expect(markup()).not.toMatch(/<details[^>]* open/);
    const said = /All (\d+) checks pass, from the root to the end entity\. The (\d+) checks, one by one/.exec(page)!;
    expect(said[1]).toBe(said[2]);
    expect(Number(said[1])).toBeGreaterThan(40);
    // A broken hierarchy names each check that fails, with its tier and why, outside the fold.
    expect(PAGE).toMatch(/\$\{failing\.length\} of \$\{pathChecks\.length\} checks fail: \$\{failing\.map\(\(c\) => `\$\{c\.tier\}, \$\{c\.name\} \(\$\{c\.detail\}\)`\)/);
    expect(PAGE.match(/<details>\s*<summary [^>]*>The \{[^}]+\} checks, one by one<\/summary>\s*<ScrollRegion aria-label="Checks of /g)).toHaveLength(3);
    expect(CMP_MAC.match(/<details>\s*<summary [^>]*>The \{[^}]+\} checks, one by one<\/summary>\s*<ScrollRegion aria-label="Checks of /g)).toHaveLength(1);
  });

  it("are where the app's own links to /ca lead: its first tab, whose sections they name", () => {
    // Three pages link to it: /e2e, for the path; /protocol-lab, for the CRL and the checks; and the navigation.
    const links = Object.entries(import.meta.glob("../**/*.{ts,tsx}", { eager: true, query: "?raw", import: "default" }))
      .filter(([f]) => !f.includes(".test.")).flatMap(([f, text]) => [...String(text).matchAll(/to[:=]\s?"(\/ca(?:\?[^"]*)?)"/g)].map((m) => `${f}: ${m[1]}`));
    expect(links.sort()).toEqual(["../App.tsx: /ca", "../components/ControlPkiSection.tsx: /ca", "../lib/labMap.ts: /ca"]);
  });

  it("are where the documents send a reader for a section", () => {
    const root = (f: string) => read(`../../../../${f}`);
    // "On `/ca?tab=mtc`, ... `<section>`": the section must be one of that tab's.
    const sent = [...root("VERIFICATION_CHECKLIST.md").matchAll(/On `\/ca(?:\?tab=(\w+))?`,[^`|]*`([^`]+)`/g)].map((m) => [m[1] ?? "hierarchy", m[2]]);
    expect(sent.length).toBeGreaterThanOrEqual(6);
    for (const [tab, section] of sent) expect(SECTIONS[tab], `${tab}: ${section}`).toContain(section);
    const named = [...root("docs/webui-pages.md").matchAll(/`\/ca\?tab=(\w+)`/g)].map((m) => m[1]);
    expect(named).toEqual(CA_TABS.slice(1).map((t) => t.id));
    for (const f of ["docs/faq.md", "docs/threat-model.md", "docs/lab-enterprise-pki-design.md"]) {
      const tabs = [...root(f).matchAll(/\/ca\?tab=(\w+)/g)].map((m) => m[1]);
      expect(tabs.length, f).toBeGreaterThan(0);
      for (const t of tabs) expect(t, f).toBe("token");
    }
  });
});

describe("what it shows", () => {
  it("renders the four tiers, issued from their requests, every check passing, on the server too", () => {
    const text = shown();
    for (const h of ["Root CA (self-signed)", "Intermediate CA", "Issuing CA", "End entity", "The issuing CA's CRL",
      "The path, checked from the root down", "Break it"]) expect(text).toContain(h);
    expect(text).toContain("CRL: current at the time asked");
    expect(text).toContain("last CRL number seen 1");
    expect(text).toContain("passes");
    expect(text).not.toMatch(/\bfails\b|Not issued/);
    expect(text).toContain("pathLenConstraint 1");
    expect(text).toContain("pathLenConstraint 0");
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("offers each way of breaking it that hierarchy.ts tests, and a way back", () => {
    for (const m of read("../lib/pki/hierarchy.ts").matchAll(/\{ id: "([a-z-]+)", label: "([^"]+)"/g)) {
      expect(shown()).toContain(m[2].replace(/'/g, "'"));
    }
    expect(PAGE).toMatch(/Put it back/);
  });

  it("offers each tier's algorithm from all 21, and reports a hierarchy it made that fails its own checks", () => {
    const m = markup();
    expect(m.match(/<select aria-label="(?:Root|Intermediate CA|Issuing CA|End-entity) algorithm"/g)).toHaveLength(4);
    // Each of the four offers all 21: ML-DSA alone and the 18 composites, first and last of each group. ML-DSA alone is
    // offered three times more: as the new key of the PBMAC1 exchange, as an ACME account key and as the Merkle Tree CA's
    // cosigners' set.
    for (const [v, n] of [["ML-DSA-44", 7], ["ML-DSA-87", 7], ["id-MLDSA44-RSA2048-PSS-SHA256", 4], ["id-MLDSA87-ECDSA-P521-SHA512", 4]] as const) {
      expect(m.match(new RegExp(`<option value="${v}"`, "g")), v).toHaveLength(n);
    }
    expect(PAGE).toMatch(/console\.error\(`CA Lab: a hierarchy it has just made fails its own checks/);
  });
});

describe("the default", () => {
  it("is a composite at every tier, made once the ML-DSA hierarchy is on screen, and every one is a composite this lab knows", async () => {
    const { COMPOSITE_DEFAULT } = await import("../lib/pki/hierarchy");
    const { ALGORITHM_BY_NAME } = await import("../lib/pki/build");
    expect(COMPOSITE_DEFAULT).toHaveLength(4);
    for (const a of COMPOSITE_DEFAULT) expect(ALGORITHM_BY_NAME[a]?.kind, a).toBe("composite");
    // No RSA (its keys wait on WebCrypto's slow generation) and no brainpool or Ed448 (certval lacks them).
    expect(COMPOSITE_DEFAULT.join(" ")).not.toMatch(/RSA|brainpool|Ed448/);
    expect(PAGE).toMatch(/useEffect\(\(\) => \{\n\s+setAlgs\(\[\.\.\.COMPOSITE_DEFAULT\]\);\n\s+void remake\(\[\.\.\.COMPOSITE_DEFAULT\]\);/);
  });
});

describe("the figure (docs/lab-diagrams-design.md section 4)", () => {
  it("draws the first hierarchy whole before anyone presses Play, as one named image", () => {
    const html = markup();
    expect(html).toMatch(/<svg id="ca-flow"[^>]*role="img"[^>]*aria-label="The hierarchy step by step"/);
    expect(shown()).toContain("The hierarchy, step by step");
    expect(shown()).toMatch(/Step (\d+) of \1: The relying party checks the end entity's certificate under the issuing CA's key, and its revocation on the CRL: all \d+ checks pass\./);
    // Four tiers and the CRL lit, and a passing result beside every tier.
    expect(html.match(/data-node="[^"]+" data-lit="true"/g)).toHaveLength(5);
    expect(html.match(/data-slot="[^"]+" data-ok="true"/g)).toHaveLength(4);
    expect(html).not.toMatch(/data-ok="false"/);
  });

  it("says which parts are this run's and which are CI's, and that CI does not check this run", () => {
    const text = shown();
    expect(text).toContain("Checked in CI, not on this run");
    expect(text).toContain("Solid: what this tab made and checked on this run");
    expect(text).toContain("Dashed: what CI checks of the same code, on hierarchies it makes from fixed seeds, not on this run.");
  });

  it("is what the PNG export captures, and the page offers WebM and GIF, since the figure moves", () => {
    expect(PAGE).toMatch(/hierarchy: "#ca-flow"/);
    expect(PAGE).toMatch(/useReplay\(steps\)/);
    expect(PAGE).not.toMatch(/animated=\{false\}/);
  });
});

describe("the ML-KEM certificate by CMP", () => {
  it("says what the exchange is and offers the three sets, a new run and each way of breaking it", () => {
    const text = shown();
    expect(text).toContain("An ML-KEM certificate, by CMP");
    expect(text).toMatch(/by the indirect method of RFC 9810: the CA returns the certificate encrypted to that key/);
    expect(text).toContain("The CA publishes the certificate only then.");
    const html = markup();
    expect(html).toMatch(/aria-label="ML-KEM parameter set"/);
    for (const n of ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]) expect(html).toContain(`<option value="${n}"`);
    for (const m of read("../lib/pki/cmp.ts").matchAll(/\{ id: "([a-z-]+)", label: "([^"]+)"/g)) expect(text).toContain(m[2].replace(/'/g, "'"));
    expect(text).toContain("Put the exchange back");
  });

  it("runs the exchange after the page draws, a later run superseding one still running, says so meanwhile, and says why it did not run", () => {
    expect(shown()).toContain("Working: running the exchange.");
    expect(PAGE).toMatch(/const n = \+\+cmpJob\.current;/);
    expect(PAGE).toMatch(/if \(n !== cmpJob\.current\) return;/);
    // A run that throws leaves nothing of an earlier run on show, only why this one did not run.
    expect(PAGE).toMatch(/setCmp\(null\);\s*setCmpError\(\(e as Error\)\.message\);/);
    expect(PAGE).toContain("`The exchange could not run: ${cmpError}.`");
    expect(PAGE).toMatch(/runCmp\(h, ML_KEM_BY_NAME\[kemSet\], random, new Date\(h\.madeAt\.getTime\(\) \+ 60_000\), cmpTamper \?\? undefined\)/);
  });

  it("draws the exchange as a sequence, and says what checks it in CI", () => {
    expect(PAGE).toMatch(/<SequenceSvg id="ca-cmp"/);
    const box = read("../lib/replay/cmpSteps.ts");
    expect(box).toContain('"Bouncy Castle 1.87 reads the CMP", "messages (job enterprise-pki, 4.4h.13)"');
    expect(box).toContain('"These checks read the CMP messages", "Bouncy Castle makes (4.4h.17)"');
  });
});

describe("the first certificate by CMP, protected with PBMAC1", () => {
  it("says what the exchange is, that it is modelled in the tab, and that the shared secret is a published lab value", () => {
    const text = shown();
    expect(text).toContain("A first certificate by CMP, the request protected with PBMAC1");
    expect(text).toMatch(/An end entity that holds no certificate cannot sign its request\. It shares a secret with the CA instead/);
    expect(text).toMatch(/Modelled in your browser\. Both parties run in this tab and nothing is sent\. The shared secret is a lab value, published here and so no secret/);
    expect(text).toMatch(/reference number pqcqkd-lab-device-0001 , secret [0-9a-f]{64} , the 64 characters of the SHA-256 of the sentence/);
    expect(text).toContain("It protects nothing.");
    for (const s of ["RFC 8018 section 7.1", "RFC 9481 section 6.1.2", "RFC 9810 Appendix C.4", "section 5.2.8 on POPOSigningKey", "section 5.3.2",
      "RFC 9483 section 4.1.5", "RFC 9810 section 8.7"]) expect(text).toContain(s);
  });

  it("offers the new key's set, the hash, the iteration count, a new run, each way of breaking it and a way back", () => {
    const html = markup();
    for (const label of ["PBMAC1 exchange: the new key", "PBMAC1 hash", "PBKDF2 iterations"]) {
      expect(html.match(new RegExp(`<select aria-label="${label}"`, "g")), label).toHaveLength(1);
    }
    for (const v of ["SHA-256", "SHA-384", "SHA-512", "1000", "10000", "100000"]) expect(html).toContain(`<option value="${v}"`);
    expect(html).toMatch(/<select aria-label="PBKDF2 iterations"[^>]*>(?:(?!<\/select>)[\s\S])*<option value="10000" selected=""/);
    const text = shown();
    expect(text).toContain("Run the PBMAC1 exchange again");
    const tampers = [...read("../lib/pki/cmpMac.ts").matchAll(/\{ id: "([a-z-]+)", label: "([^"]+)", on: "i[rp]"/g)];
    expect(tampers).toHaveLength(10);
    for (const m of tampers) expect(text).toContain(m[2]);
    expect(text).toContain("Put the PBMAC1 exchange back");
  });

  it("runs after the page draws and says so meanwhile, hands its run to the page for the CBOM, and draws it in named regions", () => {
    expect(shown()).toContain("Working: running the PBMAC1 exchange.");
    expect(PAGE).toMatch(/<CmpMacSection h=\{h\} narrow=\{narrow\} onLog=\{note\} onMade=\{setCmpMacMade\} \/>/);
    expect(PAGE).toMatch(/caCbom\(h, \{ cmp, cmpMac: cmpMacMade, acme, token: tokenH, mtc: mtcMade, ocsp: ocspMade \}\)/);
    expect(CMP_MAC).toMatch(/const n = \+\+job\.current;/);
    expect(CMP_MAC).toMatch(/<ScrollRegion aria-label="The PBMAC1 exchange, drawn">\s*<div style=\{\{ minWidth: narrow \? FIGURE_MIN_PX : undefined \}\}>\s*<SequenceSvg id="ca-cmp-mac"/);
    expect(CMP_MAC.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)).toHaveLength(2);
    expect(CMP_MAC).not.toMatch(/setInterval|setTimeout|requestAnimationFrame|download/);
    expect(CMP_MAC).not.toMatch(/secretKey|PRIVATE/);
  });
});

describe("the ACME section", () => {
  it("says what it runs and that the server is a model, offers ML-DSA and ES256 account keys, a new run and each breakage", () => {
    const text = shown();
    expect(text).toContain("An ACME client (RFC 8555) asks a model of a CA's ACME server");
    expect(text).toContain("the server is a model, not a server");
    expect(markup()).toMatch(/<select aria-label="ACME account key"/);
    for (const a of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"]) expect(markup()).toContain(`<option value="${a}"`);
    expect(text).toContain("Run the ACME exchange again");
    for (const m of read("../lib/pki/acme.ts").matchAll(/\{ id: "([a-z-]+)", label: "([^"]+)", at:/g)) expect(text).toContain(m[2]);
    expect(text).toContain("Put the ACME exchange back");
  });

  it("runs the exchange after the page draws, a later run superseding one still running, and says why it did not run", () => {
    expect(shown()).toContain("Working: running the ACME exchange.");
    expect(PAGE).toMatch(/const n = \+\+acmeJob\.current;/);
    expect(PAGE).toMatch(/if \(n !== acmeJob\.current\) return;/);
    expect(PAGE).toMatch(/setAcme\(null\);\s*setAcmeError\(\(e as Error\)\.message\);/);
    expect(PAGE).toContain("`The ACME exchange could not run: ${acmeError}.`");
  });

  it("offers the renewal in its window and after a revocation, says whose window it is, and what a Merkle Tree certificate lacks for it (RFC 9773)", () => {
    const text = shown();
    for (const l of ["Ask when to renew it, wait, and renew it then (RFC 9773)", "Revoke it, ask again when to renew it, and renew it at once (RFC 9773)",
      "After it: the renewal"]) expect(text).toContain(l);
    expect(text).toContain("RFC 9773 leaves the window to the server. This model's is computed as Let's Encrypt's Boulder computes its own");
    expect(text).toContain("The certificates on the Merkle trees tab have no such identifier.");
    expect(text).toContain("those certificates have a serial number but not the extension");
    expect(text).toContain("this page makes none up");
    expect(text).toContain("still an open issue on 25 December 2026 (letsencrypt/boulder#9226)");
    expect(text).toContain("RFC 9773 names one problem type of its own, alreadyReplaced");
    expect(PAGE).toMatch(/<table data-acme-renewal/);
  });

  it("lets the reader set the CAA record of lab.example, and shows it in presentation form (RFC 8659, RFC 8657)", () => {
    const html = markup();
    for (const [label, values] of [["CAA issue names", ["this", "other"]], ["CAA accounturi", ["this", "other", "any"]],
      ["CAA validationmethods", ["http-01", "dns-01", "any"]]] as const) {
      const select = new RegExp(`<select aria-label="${label}"[^>]*>((?:(?!</select>)[\\s\\S])*)`).exec(html);
      expect([...select![1].matchAll(/value="([^"]+)"/g)].map((m) => m[1]), label).toEqual(values);
    }
    expect(shown()).toContain("and a critical property this CA does not know");
    expect(shown()).toContain("It reads the record from this tab, without DNS or DNSSEC.");
    expect(PAGE).toMatch(/<code key=\{c\.tag\} data-caa[^>]*>\{presentCaa\("lab\.example", c\)\}<\/code>/);
  });

  it("draws the exchange as a sequence in a named region, and says what checks it in CI", () => {
    expect(PAGE).toMatch(/<ScrollRegion aria-label="The ACME exchange, drawn">[\s\S]*?<SequenceSvg id="ca-acme"/);
    expect(read("../lib/replay/acmeSteps.ts")).toContain('"RFC 7515\'s ES256 example (4.4h.36)"');
  });
});

describe("the Merkle Tree Certificates section", () => {
  it("says what it models, from which drafts, that they may change, and that its keys are kept nowhere", () => {
    const text = shown();
    expect(text).toContain("Merkle Tree Certificates, a model");
    expect(text).toContain("draft-ietf-plants-merkle-tree-certs-09 and draft-ietf-tls-trust-anchor-ids-08, Internet-Drafts of 2 December 2026");
    expect(text).toContain("that may still change");
    expect(text).toContain("the keys are made in this tab and kept nowhere");
  });

  it("starts with the site's standalone certificate sent and every step of section 7.2 passing", () => {
    const text = shown();
    expect(text).toContain("standalone (sent)");
    expect(text).toContain("It sends 32473.1: no trusted landmark: the CA ID alone.");
    expect(text).toContain("12. the cosignatures satisfy the cosigner policy passes");
    expect(text).toContain("now is inside its validity passes");
    expect(text).toContain("None yet: the CA allocates one when the clock moves.");
  });

  it("offers the cosigners' set, the policies, the staleness limits, the request, the server's answer to no match, the clock, the update, a renewal, a new CA, each way of breaking it and a way back", () => {
    const html = markup();
    for (const label of ["Cosigner algorithm", "Cosigner policy", "Landmark state too old when", "The relying party asks for",
      "When nothing matches, the server"]) expect(html.match(new RegExp(`<select aria-label="${label}"`, "g")), label).toHaveLength(1);
    for (const v of ["ca", "caAndOne", "caAndBoth", "landmarkOrWeek", "hour", "day", "week", "state", "newest", "empty", "fallback", "fail"]) {
      expect(html).toContain(`<option value="${v}"`);
    }
    // The cosigners sign with ML-DSA-44 until the reader chooses -65 or -87 (row 4.4h.55), and the state is too old,
    // by default, once no landmark it trusts is active or a week after its last update (row 4.4h.56).
    expect(html).toMatch(/<select aria-label="Cosigner algorithm"[^>]*>(?:(?!<\/select>)[\s\S])*<option value="ML-DSA-44" selected=""/);
    expect(html).toMatch(/<select aria-label="Landmark state too old when"[^>]*>(?:(?!<\/select>)[\s\S])*<option value="landmarkOrWeek" selected=""/);
    const text = shown();
    expect(text).toContain("three ML-DSA-44 signatures here, 2,420 bytes each");
    for (const l of ["Move the clock an hour", "Move the clock a day", "Move the clock a week", "Update the relying party's landmarks",
      "Renew the site's certificate", "Begin again with a new CA", "Put the certificate back"]) expect(text).toContain(l);
    for (const m of read("../lib/pki/mtcScenario.ts").matchAll(/\{ id: "([a-z]+)", label: "([^"]+)"/g)) expect(text).toContain(m[2]);
  });

  it("shows the site's certificates, the server's list of trust anchors and the recovery step, with nothing to recover on its first render", () => {
    const text = shown();
    expect(text).toContain("The site's certificates (section 10.4)");
    expect(text).toContain("Recovery (draft-ietf-tls-trust-anchor-ids-08 section 5.6)");
    expect(text).toContain("trust_anchors: 32473.1, in the server's order");
    expect(text).toContain("It needs no recovery: the first connection succeeded.");
    expect(MTC).toMatch(/<ScrollRegion aria-label="The site's certificates">/);
    expect(MTC).toMatch(/<ScrollRegion aria-label="Recovery">/);
  });

  it("is the end entity's: the page passes the end entity's key down, and the section says its certificates carry it (row 4.4h.59)", () => {
    // On the server the page draws its first hierarchy, ML-DSA alone, whose end entity is ML-DSA-44.
    expect(shown()).toContain("The site is the hierarchy's end entity: its certificates carry the end entity's ML-DSA-44 key, 1,334 bytes "
      + "of SubjectPublicKeyInfo in every size below, and a new hierarchy starts this section again with its end entity's key.");
    expect(PAGE).toMatch(/const endEntity = useMemo\(\(\) => siteKeyOf\(h\.tiers\[3\]\.party\), \[h\]\);/);
    expect(PAGE).toMatch(/<MtcSection [^>]*endEntity=\{endEntity\}/);
    // Every new world the section makes is for that key.
    expect(MTC.match(/newWorld\(/g)).toHaveLength(MTC.match(/newWorld\([^)]*endEntity\.spki\)/g)!.length);
  });

  it("passes the cosigners' set to the freshness model, which counts the standalone certificate's bytes in it", () => {
    expect(PAGE).toMatch(/<MtcSection [^>]*onCosigners=\{setMtcCosigners\}/);
    expect(PAGE).toMatch(/<TrustFreshnessPanel narrow=\{narrow\} cosigners=\{mtcCosigners\} \/>/);
    const panel = read("../components/TrustFreshnessPanel.tsx");
    expect(panel).toMatch(/standaloneCost\(cosigners, COSIGNATURES\)\.words/);
    expect(panel).not.toMatch(/2,?420|ML_DSA\[/);
  });

  it("runs nothing on a timer, and saves certificates, the site's log entry and the landmarks but never a key", () => {
    expect(MTC).not.toMatch(/setInterval|setTimeout|requestAnimationFrame/);
    expect(MTC).toMatch(/certificateWithProperties\(v\.last\.choice\.chosen!\.properties, v\.sent!\)/);
    expect(MTC).toMatch(/tbsLogEntryPem\(readTbsCertificate\(decode\(v\.sent!\)\.children\[0\]\.raw\)\.fields\)/);
    expect(shown()).toContain("Save the site's log entry as PEM");
    expect(MTC).toMatch(/toPem\("CERTIFICATE", world\.caCertificate\)/);
    expect(MTC).not.toMatch(/secretKey|PRIVATE/);
  });
});

describe("the issuing CA's key in a PKCS#11 token", () => {
  it("says it is a model in the tab, names its standard, and offers each request the token must refuse and a way back", () => {
    const text = shown();
    expect(text).toContain("The issuing CA's key in a PKCS#11 token, a model");
    expect(text).toContain("The token is a model in this tab, not a device, and its keys are kept nowhere");
    expect(text).toContain("PKCS#11 3.2 (OASIS Standard, 3 June 2026)");
    const script = read("../lib/pki/pkcs11Script.ts");
    const list = script.slice(script.indexOf("export const TOKEN_BREAKS"));
    const breaks = [...list.slice(0, list.indexOf("] as const;")).matchAll(/\{ id: "([a-z-]+)", label: "([^"]+)", expect:/g)];
    expect(breaks).toHaveLength(6);
    for (const m of breaks) expect(text).toContain(m[2]);
    for (const l of ["Make the token and the hierarchy again", "Put the token back"]) expect(text).toContain(l);
  });

  it("runs nothing on a timer and saves nothing", () => {
    expect(TOKEN).not.toMatch(/setInterval|setTimeout|requestAnimationFrame|download/);
    expect(TOKEN).not.toMatch(/secretKey|PRIVATE/);
  });

  it("puts its figure and its two tables in named regions", () => {
    expect(TOKEN.match(/<table/g)).toHaveLength(2);
    expect(TOKEN.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)).toHaveLength(3);
    expect(TOKEN).toMatch(/<ScrollRegion aria-label="The calls to the token, drawn">\s*<div style=\{\{ minWidth: narrow \? FIGURE_MIN_PX : undefined \}\}>\s*<SequenceSvg id="ca-token"/);
  });
});

describe("what it does not do", () => {
  it("makes no request", () => {
    for (const src of [PAGE, ...LIB]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("does not load the RFC test vectors, and saves certificates and requests but never a private key", () => {
    for (const src of [PAGE, ...LIB]) expect(src).not.toMatch(/vectors\//);
    expect(PAGE).toMatch(/toPem\("CERTIFICATE", t\.der!\)/);
    expect(PAGE).toMatch(/toPem\("CERTIFICATE REQUEST", t\.request!\)/);
    expect(PAGE).not.toMatch(/secretKey|PRIVATE/);
  });
});

describe("the wording", () => {
  it("does not say validated, certified, compliant or approved, anywhere a reader can see", () => {
    expect(shown()).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
  });

  it("names its standards", () => {
    for (const s of ["RFC 2986", "RFC 9881", "RFC 10073", "RFC 5280"]) expect(PAGE).toContain(s);
  });
});

describe("registration", () => {
  it("is in the sidebar and the router (/pgp follows it since 2026-12-03)", () => {
    expect(APP).toMatch(/\{ to: "\/ca",\s+label: "CA Lab" \},\n/);
    expect(APP).toMatch(/<Route path="\/ca" element=\{<CaLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets the checks tables, and the figures, scroll in their own named boxes", () => {
    // The tier cards' table, the two CRLs' (the hierarchy's, and the ACME server's after a revocation) and the renewal's
    // are two columns of short text, which break inside their cells; the three checks tables and the three figures sit
    // in named regions.
    expect(PAGE.match(/<table/g)).toHaveLength(7);
    expect(PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)).toHaveLength(6);
    expect(PAGE).toMatch(/<ScrollRegion aria-label="The hierarchy, drawn">\s*<div style=\{\{ minWidth: narrow \? FIGURE_MIN_PX : undefined \}\}>\s*<FlowSvg/);
    expect(PAGE).toMatch(/narrowColumns\(narrow, "1fr 1fr"\)/);
  });
});

describe("Let's Encrypt's Boulder (row 4.4h.91)", () => {
  it("is named in the footnote with the configuration CI runs, which is not Let's Encrypt's production", () => {
    const text = shown().replace(/\s+/g, " ");
    expect(text).toContain("Let's Encrypt's Boulder v0.20261214.0, run in CI from its own compose file with its "
      + "test/config-next configuration, which is not what Let's Encrypt runs in production, takes an ML-DSA-44 account key "
      + "and refuses ML-DSA-65 and -87, refuses an ML-DSA certificate key under its default profile, and under its "
      + "mtcshortlived profile issues a Merkle Tree certificate that this page's relying party verifies: row 4.4h.91.");
  });

  it("serves the ACME client in CI under that profile, which the page itself does not ask for (row 4.4h.92)", () => {
    const text = shown().replace(/\s+/g, " ");
    expect(text).toContain("In CI it also serves the ACME client, which asks for that profile only because Boulder's directory "
      + "names it, and takes the single Merkle Tree certificate it gets once this page's relying party verifies it; on this "
      + "page the client asks for no profile: row 4.4h.92.");
  });
});

describe("NSS 3.135's verifiers (row 4.4h.67)", () => {
  it("are named in the footnote, mozilla::pkix among them", () => {
    const text = shown().replace(/\s+/g, " ");
    expect(text).toContain("NSS 3.135's three verifiers, mozilla::pkix among them, read this page's ML-DSA hierarchies "
      + "and refuse each breakage of the path, and NSS's request and CRL checks refuse the broken request, the CRL signed "
      + "with another key and the CRL of a CA without cRLSign: row 4.4h.67.");
  });
});

describe("wolfSSL 5.9.6's CRLs (row 4.4h.93)", () => {
  it("are named in the footnote with the one thing they lack", () => {
    expect(shown().replace(/\s+/g, " ")).toContain("wolfSSL 5.9.6 signs CRLs of the issuing CA with its ML-DSA-65 key; this "
      + "page's checks verify them and name the one thing they lack, the authority key identifier RFC 5280 asks of every CRL: "
      + "row 4.4h.93.");
  });
});

describe("wolfPKCS11 2.2.0, the third token (row 4.4h.94)", () => {
  it("is named in the footnote with the attribute it does not take and its pinned differences", () => {
    expect(shown().replace(/\s+/g, " ")).toContain("wolfPKCS11 2.2.0 is a third: it refuses the key pairs as the others are "
      + "asked for them, as it takes no CKA_ALLOWED_MECHANISMS, and with keys made without that attribute it answers all but "
      + "six of the 32 steps as the standard does, those six pinned: row 4.4h.94.");
  });
});
