/**
 * What /ca, /pki and /tls say of Japan's CRYPTREC Ciphers List beside each choice of algorithm (checklist row 4.4h.124).
 * That the table is the PDF's is CI's cryptrec-list to check, not this file's.
 */
import { describe, expect, it } from "vitest";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

import { CryptrecLine, CryptrecTable2 } from "../../components/CryptrecTable2";
import CaLab from "../../pages/CaLab";
import PkiLab from "../../pages/PkiLab";
import TlsLab from "../../pages/TlsLab";
import { ALGORITHMS } from "./build";
import { inTable2, TABLE2, TABLE2_NOTES } from "./cryptrec";
import { ACCOUNT_ALGS } from "./jose";
import { ML_KEM_SETS } from "./mlkemKeys";

const shown = (e: Parameters<typeof renderToStaticMarkup>[0]) => renderToStaticMarkup(createElement(MemoryRouter, null, e))
  .replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
const SILENT = "the list says nothing about composites or hybrids";

describe("what the list says of each algorithm the pages offer", () => {
  it("ML-DSA: all three, ML-DSA-44 with the list's preference for the other two", () => {
    expect(inTable2("ML-DSA-44")).toBe("in its Table 2 (post-quantum), Category 1 or 2 (notes 2-2, 2-3, 2-4); ML-DSA-65 or ML-DSA-87 is recommended wherever possible");
    expect(inTable2("ML-DSA-65")).toBe("in its Table 2 (post-quantum), Category 3 (note 2-2)");
    expect(inTable2("ML-DSA-87")).toBe("in its Table 2 (post-quantum), Category 5 (note 2-2)");
  });

  it("ML-KEM: 768 and 1024, not 512", () => {
    expect(ML_KEM_SETS.map((k) => [k.name, inTable2(k.name)])).toEqual([
      ["ML-KEM-512", "not in its Table 2 (post-quantum)"], ["ML-KEM-768", "in its Table 2 (post-quantum), Category 3"], ["ML-KEM-1024", "in its Table 2 (post-quantum), Category 5"]]);
  });

  it("SLH-DSA: the 192 and 256 sets, not the 128 ones", () => {
    for (const h of ["SHA2", "SHAKE"]) for (const v of ["s", "f"]) {
      expect([128, 192, 256].map((n) => inTable2(`SLH-DSA-${h}-${n}${v}`))).toEqual(
        ["not in its Table 2 (post-quantum)", "in its Table 2 (post-quantum), Category 3 (note 2-2)", "in its Table 2 (post-quantum), Category 5 (note 2-2)"]);
    }
  });

  it("nothing about a composite or a hybrid; a classical algorithm alone is not in it", () => {
    for (const a of ALGORITHMS) expect(inTable2(a.name) === SILENT, a.name).toBe(a.kind === "composite");
    for (const g of ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]) expect(inTable2(g)).toBe(SILENT);
    for (const n of ["x25519", "ECDSA P-256", "ECDSA P-384", "Ed25519", ...ACCOUNT_ALGS.filter((a) => !a.startsWith("ML-"))]) {
      expect(inTable2(n)).toBe("not in its Table 2 (post-quantum)");
    }
  });
});

describe("the line and the table", () => {
  it("links to the list, says whose it is and for what, and names algorithms it treats alike once", () => {
    const html = renderToStaticMarkup(createElement(CryptrecLine, { names: ["ML-DSA-65", "id-MLDSA44-Ed25519-SHA512", "ML-DSA-65", "id-MLDSA65-Ed25519-SHA512"] }));
    expect(html).toContain('href="https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2026.pdf"');
    expect(html.replace(/<[^>]+>/g, "")).toBe("The cipher list for government procurement in Japan is CRYPTREC LS-0001-2026. "
      + `ML-DSA-65: in its Table 2 (post-quantum), Category 3 (note 2-2). MLDSA44-Ed25519-SHA512, MLDSA65-Ed25519-SHA512: ${SILENT}.`);
  });

  it("the table shows every row, explains every footnote a row has and no other, and claims nothing of this page", () => {
    const text = shown(createElement(CryptrecTable2));
    for (const r of TABLE2.rows) expect(text).toContain(` ${r.name} `);
    expect(Object.keys(TABLE2_NOTES)).toEqual([...new Set(TABLE2.rows.flatMap((r) => r.notes as string[]))]
      .sort((a, b) => Number(a.slice(2)) - Number(b.slice(2))));
    expect(text).toContain("recommends Category 3 or higher");
    for (const t of [text, ...TABLE2.rows.map((r) => inTable2(r.name))]) {
      expect(t).not.toMatch(/\b(compl(y|ies|iant|iance)|conform\w*|approved|certified|validated)\b/i);
    }
  });

  it("each page says it on its first render, of the algorithms chosen", () => {
    const ca = shown(createElement(CaLab));
    expect(ca.match(/in Japan is CRYPTREC LS-0001-2026 \./g)).toHaveLength(5);
    expect(ca).toContain("ML-KEM-768: in its Table 2 (post-quantum), Category 3.");
    expect(ca).toContain("Security category");
    expect(shown(createElement(PkiLab))).toContain("in Japan is CRYPTREC LS-0001-2026 .");
    expect(shown(createElement(TlsLab))).toContain(`X25519MLKEM768: ${SILENT}.`);
  });
});
