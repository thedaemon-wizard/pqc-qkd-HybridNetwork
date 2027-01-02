import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type { Plugin } from "vite";

import cards from "./src/lib/pageCards.json" with { type: "json" };
import { PAGES } from "./src/lib/labMap.ts";

/**
 * What a search engine and a shared link get of each page before any script runs: LinkedIn and the like read the HTML only, and
 * it was the same for every address until 2027-01-02. The build writes one HTML file for each card of src/lib/pageCards.json,
 * /tls as tls.html and /tls?tab=shipped as tls.shipped.html, and nginx.conf picks it; the body is index.html's own.
 *
 * Links in these tags must be whole addresses, and the build does not know the site's: nginx puts the visitor's own in the
 * place of ORIGIN. Served by anything else it stays a name that leads nowhere (RFC 2606).
 */
export const ORIGIN = "https://origin.invalid";
export const SITE_TITLE = "PQC-QKD Hybrid PoC";

export type Card = (typeof cards)[number];

/** The file, without its ending, that holds the head of an address, and the picture of its card. */
export const cardFile = (address: string): string => address.slice(1).replace("?tab=", ".") || "index";

const escape = (s: string): string => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

export function withHead(html: string, card: Card): string {
  const at = ORIGIN + card.address, text = escape(card.description), title = escape(card.title);
  const meta = (kind: string, name: string, content: string) => `<meta ${kind}="${name}" content="${content}" />`;
  const head = [
    `<title>${escape(`${PAGES[card.address.split("?")[0]].title} — ${SITE_TITLE}`)}</title>`,
    meta("name", "description", text),
    meta("property", "og:type", "website"), meta("property", "og:site_name", SITE_TITLE), meta("property", "og:url", at),
    meta("property", "og:title", title), meta("property", "og:description", text),
    meta("property", "og:image", `${ORIGIN}/cards/${cardFile(card.address)}.png`),
    meta("property", "og:image:width", "1200"), meta("property", "og:image:height", "630"), meta("property", "og:image:alt", title),
    meta("name", "twitter:card", "summary_large_image"),
  ].join("\n    ");
  const parts = html.split(/<title>[^<]*<\/title>/);
  if (parts.length !== 2) throw new Error(`index.html has ${parts.length - 1} titles, not one`);
  return parts.join(head);
}

export function pageHeads(): Plugin {
  return {
    name: "page-heads", apply: "build",
    writeBundle({ dir }) {
      const html = readFileSync(join(dir!, "index.html"), "utf8");
      for (const card of cards) writeFileSync(join(dir!, `${cardFile(card.address)}.html`), withHead(html, card));
      writeFileSync(join(dir!, "robots.txt"), `User-agent: *\nAllow: /\n\nSitemap: ${ORIGIN}/sitemap.xml\n`);
      writeFileSync(join(dir!, "sitemap.xml"), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${
        cards.map((c) => `  <url><loc>${ORIGIN}${c.address}</loc></url>\n`).join("")}</urlset>\n`);
    },
  };
}
