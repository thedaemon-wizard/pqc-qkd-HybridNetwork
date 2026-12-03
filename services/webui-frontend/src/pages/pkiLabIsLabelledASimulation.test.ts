/**
 * /pki says what it is before anything is shown, makes no request of its own,
 * keeps nothing it makes, and claims nothing its checks do not show.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import PkiLab from "./PkiLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("PkiLab.tsx");
const LIB = ["der.ts", "mldsaKeys.ts", "composite.ts", "traditional.ts", "x509.ts", "build.ts", "oids.ts"].map((f) => read(`../lib/pki/${f}`))
  .concat(read("../lib/cbom/cbom.ts"), read("../components/CbomPanel.tsx"));
const APP = read("../App.tsx");
const markup = () => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(PkiLab)));
const shown = () => markup().replace(/<[^>]+>/g, " ")
  .replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above every control", () => {
    expect(banner).toMatch(/<b>Simulation, not the running stack\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("Make a new chain"));
    expect(start).toBeLessThan(PAGE.indexOf('type="file"'));
  });

  it("says the keys are made here, kept nowhere, and used by nothing in the testbed", () => {
    expect(banner).toMatch(/made in your browser, RSA keys by its WebCrypto and the others from fresh random seeds, and are not kept, sent or used by the testbed/);
    expect(banner).toMatch(/its VPN lanes authenticate with pre-shared keys/);
  });

  it("says its checks are not RFC 5280 path validation", () => {
    expect(banner).toMatch(/not the algorithm of RFC 5280 section 6: no revocation, no policies and no name constraints/);
  });
});

describe("what it shows", () => {
  it("renders a chain whose every check passes, on the server too", () => {
    const text = shown();
    for (const h of ["Make a chain", "Root (self-signed)", "End entity (signed by the root)", "Checks", "Break it",
      "Check a certificate file"]) expect(text).toContain(h);
    expect(text).toContain("passes");
    expect(text).not.toMatch(/\bfails\b/);
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("offers each way of breaking it that build.ts tests, and a way back", () => {
    const build = read("../lib/pki/build.ts");
    for (const m of build.matchAll(/\{ id: "([a-z-]+)", label: "([^"]+)"/g)) expect(shown()).toContain(m[2]);
    expect(PAGE).toMatch(/Put it back/);
  });
});

describe("the CBOM", () => {
  it("offers the chain as a CycloneDX 1.7 CBOM, each algorithm with its category, what it did and what did it", () => {
    const text = shown();
    expect(text).toContain("The chain as a CBOM (CycloneDX 1.7)");
    expect(text).toContain("Save the chain as a CycloneDX CBOM");
    expect(text).toMatch(/ML-DSA-65 signature 3 keygen, sign, verify @noble\/post-quantum \d+\.\d+\.\d+/);
    expect(text).toMatch(/ML-DSA-44 signature 2 keygen @noble\/post-quantum \d+\.\d+\.\d+/);
    expect(text).toMatch(/SHA-256 hash — digest @noble\/hashes \d+\.\d+\.\d+/);
  });

  it("describes the chain as made, whatever is broken, and saves it as CycloneDX's media type", () => {
    expect(PAGE).toMatch(/useMemo\(\(\) => pkiCbom\(chain, chain\.madeAt\), \[chain\]\)/);
    const panel = read("../components/CbomPanel.tsx");
    expect(panel).toMatch(/downloadTextAs\(file, "cdx\.json", `\$\{JSON\.stringify\(stamped\(bom\), null, 2\)\}\\n`, MEDIA_TYPE\)/);
  });
});

describe("the algorithms", () => {
  it("offers, for the root and for the end entity, ML-DSA alone and each of RFC 10073's 18 composites, in two groups", () => {
    const html = markup();
    for (const label of ["Root algorithm", "End-entity algorithm"]) {
      const at = html.indexOf(`aria-label="${label}"`);
      const select = html.slice(at, html.indexOf("</select>", at));
      expect(select.match(/<optgroup/g)).toHaveLength(2);
      expect(select).toContain('label="ML-DSA alone (RFC 9881)"');
      expect(select).toContain('label="Composite ML-DSA (RFC 10073)"');
      expect(select.match(/<option /g)).toHaveLength(21);
      expect(select).toContain('value="id-MLDSA87-ECDSA-P521-SHA512"');
    }
  });

  it("makes a new chain when one is chosen, and starts with ML-DSA alone, made before the first render", () => {
    expect(PAGE).toMatch(/onChange=\{\(e\) => choose\(which, e\.target\.value\)\}/);
    expect(PAGE).toMatch(/useState<Chain>\(\(\) => makeMlDsaChain\(FIRST\.root, FIRST\.leaf\)\)/);
  });

  it("keeps the three ways only a composite has disabled on an ML-DSA root", () => {
    const html = markup();
    for (const label of ["Change one byte of its traditional signature", "Strip it to its ML-DSA part and check it as plain ML-DSA",
      "Strip it to its traditional part and check it as a plain signature"]) {
      expect(html).toMatch(new RegExp(`<button disabled=""[^>]*>${label}</button>`));
    }
  });

  it("reports on the console a chain it has just made that fails its own checks", () => {
    expect(PAGE).toMatch(/if \(failing\.length\) console\.error\(`PKI Lab: a chain it has just made fails its own checks/);
  });
});

describe("what it does not do", () => {
  it("makes no request", () => {
    for (const src of [PAGE, ...LIB]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("does not load the RFC test vectors", () => {
    for (const src of [PAGE, ...LIB]) expect(src).not.toMatch(/vectors\//);
  });

  it("saves certificates, and never a private key", () => {
    expect(PAGE).toMatch(/toPem\("CERTIFICATE", p\.der\)/);
    expect(PAGE).not.toMatch(/secretKey|PRIVATE/);
  });
});

describe("the wording", () => {
  it("does not say validated, certified, compliant or approved, anywhere a reader can see", () => {
    expect(shown()).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
  });

  it("names its standards", () => {
    for (const s of ["FIPS 204", "RFC 9881", "RFC 10073", "RFC 5280"]) expect(PAGE).toContain(s);
  });
});

describe("registration", () => {
  it("is in the sidebar and the router", () => {
    expect(APP).toMatch(/\{ to: "\/pki",\s+label: "PKI Lab" \},\n/);
    expect(APP).toMatch(/<Route path="\/pki" element=\{<PkiLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets every wide table scroll in its own named box", () => {
    const tables = PAGE.match(/<table/g)!.length;
    const regions = PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    // The certificate cards' table is two columns of short text; every other table sits in a named region
    // (the checks table is drawn twice, once in each of two regions).
    expect(regions).toBe(tables);
    expect(PAGE).toMatch(/narrowColumns\(narrow, "1fr 1fr"\)/);
  });
});

describe("the comparison with the browser's own ML-DSA (row 4.4f.16)", () => {
  it("offers it for the three sets, says it runs in the tab and sends nothing, and names its row", () => {
    const text = shown();
    expect(text).toContain("The page's ML-DSA against this browser's own");
    expect(text).toContain("Compare with this browser's own ML-DSA");
    expect(text).toContain("ML-DSA-44, ML-DSA-65, ML-DSA-87");
    expect(text).toContain("The keys are made in this tab and kept nowhere; nothing is sent.");
    expect(text).toContain("row 4.4f.16");
    // Nothing runs until the button is pressed: no result before it.
    expect(markup()).not.toContain("data-browser-crypto");
  });
});
