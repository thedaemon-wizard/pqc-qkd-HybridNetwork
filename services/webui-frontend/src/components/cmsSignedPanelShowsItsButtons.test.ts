/**
 * /pki's CMS section (CmsSignedPanel.tsx) on its first render: with an ML-DSA end entity it says it needs a composite
 * one and names RFC 9882 for ML-DSA alone; with a composite end entity it offers to sign with that composite and the
 * seven break buttons, and says where RFC 10082's own example is checked (checklist row 4.4f.21).
 */
import { describe, expect, it } from "vitest";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import CmsSignedPanel from "./CmsSignedPanel";
import { COMPOSITE_BY_NAME } from "../lib/pki/composite";
import { fromBase64 } from "../lib/pki/der";
import { readCertificate } from "../lib/pki/x509";
import { APPENDIX_E } from "../lib/pki/vectors/rfc10073Appendices";

const NAME = "id-MLDSA65-ECDSA-P256-SHA512";
const cert = readCertificate(fromBase64(APPENDIX_E.tests.find((t) => t.tcId === NAME)!.x5c));
const shown = (signer: Parameters<typeof CmsSignedPanel>[0]["signer"]) =>
  renderToStaticMarkup(createElement(CmsSignedPanel, { signer, cert, narrow: false, note: () => {} }))
    .replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the CMS section", () => {
  it("with an ML-DSA end entity, asks for a composite one and names RFC 9882", () => {
    const text = shown(null);
    expect(text).toContain("This section needs a composite end entity");
    expect(text).toContain("RFC 9882");
    expect(text).not.toContain("Sign with");
  });

  it("with a composite end entity, offers to sign with it and the seven break buttons", () => {
    const text = shown({ alg: COMPOSITE_BY_NAME[NAME], sign: async () => new Uint8Array() });
    expect(text).toContain("Sign with MLDSA65-ECDSA-P256-SHA512");
    for (const b of ["Another digest in SignerInfo", "NULL parameters", "No message-digest attribute", "Algorithm protection names another composite",
      "One changed bit of the content",
      "One changed bit of the ML-DSA half", "One changed bit of the traditional half"]) expect(text).toContain(b);
    expect(text).toContain("RFC 10082's own example (Appendix B)");
    expect(text).toMatch(/checklist row 4\.4f\.21/);
  });
});
