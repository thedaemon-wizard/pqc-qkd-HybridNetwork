/** The panel shows the model's own answers, starts on users outside the network, and says what it leaves out. */
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import UsersOutsidePanel from "./UsersOutsidePanel";

const html = renderToStaticMarkup(createElement(UsersOutsidePanel));
const shown = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");

describe("what protects users outside the QKD network", () => {
  it("starts with a mobile user and a later break of ML-KEM, and says which stretches are read", () => {
    expect(shown).toContain("The data is read: from user A to the QKD network and from the QKD network to user B.");
    expect(html).toContain('aria-label="from user A to the QKD network: ML-KEM, is read; across the QKD network: QKD + ML-KEM, stays closed; from the QKD network to user B: ML-KEM, is read"');
  });

  it("has the answer for each way, with and without a key of the users' own", () => {
    const rows = [...html.matchAll(/<tr[^>]*><th scope="row"[^>]*>(\d)[^<]*<\/th>(.*?)<\/tr>/g)]
      .map((m) => [m[1], ...[...m[2].matchAll(/<td[^>]*>([^<]*)<\/td>/g)].map((c) => c[1])].join("|"));
    expect(rows).toEqual([
      "1|no|stays closed|is read|no gateway on the way", "1|yes|stays closed|stays closed|no gateway on the way",
      "2|no|is read|stays closed|is read", "2|yes|is read|stays closed|stays closed",
      "3|no|is read|is read|is read", "3|yes|is read|stays closed|stays closed",
    ]);
  });

  it("is called a model, names its sources and what is left out", () => {
    expect(shown).toMatch(/\(a model\)/);
    expect(shown).toMatch(/No cryptography runs here/);
    expect(shown).toMatch(/ITU-T Y Suppl\. 79 \(11\/2023\), clause 8/);
    expect(shown).toMatch(/Left out: authentication, attackers who change messages/);
  });
});
