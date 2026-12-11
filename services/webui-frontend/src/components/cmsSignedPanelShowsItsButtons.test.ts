/**
 * /pki's CMS section (CmsSignedPanel.tsx) on its first render: with an ML-DSA end entity it offers to sign with it, as
 * RFC 9882 has ML-DSA alone in the CMS; with a composite end entity it offers to sign with the composite (RFC 10082) and
 * enables the composite's break buttons. It offers the parallel signers, the detached, RFC 5752 and RFC 3161 options,
 * the inputs that read a SignedData file, and says where the checks are tested (checklist rows 4.4f.21 and 4.4f.24).
 */
import { describe, expect, it } from "vitest";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import CmsSignedPanel from "./CmsSignedPanel";
import { makeChain, makeMlDsaChain, type Chain } from "../lib/pki/build";

const markup = (chain: Chain) => renderToStaticMarkup(createElement(CmsSignedPanel, { chain, narrow: false, note: () => {} }));
const shown = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ");
/** Whether the button labelled `label` is disabled in the markup. */
const disabled = (html: string, label: string) =>
  new RegExp(`<button[^>]*disabled=""[^>]*>${label.replace(/[()]/g, "\\$&").replace(/'/g, "&#x27;")}</button>`).test(html);

describe("the CMS section", () => {
  it("with an ML-DSA end entity, offers to sign with it (RFC 9882) and its own break, not a composite's", () => {
    const html = markup(makeMlDsaChain("ML-DSA-65", "ML-DSA-44"));
    const text = shown(html);
    expect(text).toContain("Sign with ML-DSA-44");
    expect(text).toContain("RFC 9882");
    expect(disabled(html, "One changed bit of the end entity's signature")).toBe(false);
    expect(disabled(html, "One changed bit of the ML-DSA half")).toBe(true);
    // a break that needs a second signer, RFC 5752 or time stamps turns them on for its run
    for (const b of ["Strip a SignerInfo after signing", "Alter one multiple-signatures hash", "Time-stamp another value"]) expect(disabled(html, b)).toBe(false);
  });

  it("with a composite end entity, offers to sign with it, the options, every break button and the file inputs", async () => {
    const html = markup(await makeChain("ML-DSA-65", "id-MLDSA65-ECDSA-P256-SHA512"));
    const text = shown(html);
    expect(text).toContain("Sign with MLDSA65-ECDSA-P256-SHA512");
    for (const b of ["Another digest in SignerInfo", "NULL parameters", "No message-digest attribute", "Algorithm protection names another algorithm",
      "One changed bit of the content", "One changed bit of the ML-DSA half", "One changed bit of the traditional half",
      "Strip a SignerInfo after signing", "Alter one multiple-signatures hash", "Time-stamp another value",
      "A TSA whose extKeyUsage is not critical"]) expect(text).toContain(b);
    expect(disabled(html, "One changed bit of the ML-DSA half")).toBe(false);
    expect(disabled(html, "One changed bit of the end entity's signature")).toBe(true);
    for (const p of ["ML-DSA-65 (RFC 9882)", "SLH-DSA-SHA2-128f (RFC 9814)", "ECDSA P-256 with SHA-256 (RFC 5753)", "ECDSA P-384 with SHA-384 (RFC 5753)",
      "Ed25519, which these checks do not take", "Detached", "Bind the SignerInfos (RFC 5752)", "Time-stamp each signature (RFC 3161)"]) expect(text).toContain(p);
    for (const input of ["SignedData file", "Detached content file", "Certificate files for the SignedData"]) expect(html).toContain(`aria-label="${input}"`);
    expect(text).toContain("RFC 10082's own example (Appendix B)");
    expect(text).toMatch(/checklist rows 4\.4f\.21 and 4\.4f\.24/);
  }, 30_000);
});
