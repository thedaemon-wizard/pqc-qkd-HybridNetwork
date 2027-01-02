// What a shared link and a search engine get of each page (pageHeads.ts, lib/pageCards.json).
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { cardFile, ORIGIN, withHead } from "../pageHeads";
import { PAGES, TLS_TABS } from "./lib/labMap";
import cards from "./lib/pageCards.json";

const at = (p: string) => fileURLToPath(new URL(p, import.meta.url));
const HTML = readFileSync(at("../index.html"), "utf8");

describe("the cards of shared links", () => {
  it("are one for each route, and one for the tab that the posts link to", () => {
    expect(cards.map((c) => c.address).filter((a) => !a.includes("?")).sort()).toEqual(Object.keys(PAGES).sort());
    expect(cards.map((c) => c.address).filter((a) => a.includes("?"))).toEqual(["/tls?tab=shipped"]);
    expect(TLS_TABS.map((t) => t.id)).toContain("shipped");
    expect(new Set(cards.map((c) => c.title)).size).toBe(cards.length);
  });

  it.each(cards)("$address fits a feed's space and has its picture", (card) => {
    expect(card.title.length).toBeLessThanOrEqual(70);
    expect(card.description.length).toBeLessThanOrEqual(200);
    const file = at(`../public/cards/${cardFile(card.address)}.png`);
    expect(existsSync(file), `${file}: scripts/page_cards.mjs makes it`).toBe(true);
    const png = readFileSync(file);
    expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([1200, 630]);
  });

  it("put their words into the head as text, and change nothing else of the page", () => {
    const html = withHead(HTML, { address: "/tls?tab=shipped", title: 'a "b" <c> & d', description: "e" });
    expect(html).toContain('<meta property="og:title" content="a &quot;b&quot; &lt;c> &amp; d" />');
    expect(html).toContain("<title>TLS Lab — PQC-QKD Hybrid PoC</title>");
    expect(html).toContain(`<meta property="og:image" content="${ORIGIN}/cards/tls.shipped.png" />`);
    expect(html.slice(html.indexOf("<style>"))).toBe(HTML.slice(HTML.indexOf("<style>")));
  });

  it("have a file name that nginx.conf builds from the address", () => {
    expect(cards.map((c) => cardFile(c.address)).slice(0, 2)).toEqual(["index", "e2e"]);
    expect(cardFile("/tls?tab=shipped")).toBe("tls.shipped");
    const nginx = readFileSync(at("../nginx.conf"), "utf8");
    expect(nginx).toContain("try_files $uri $uri$tab_file.html $uri.html /index.html;");
    expect(nginx).toContain(`sub_filter "${ORIGIN}"`);
    expect(nginx).toContain('"~^[a-z]+$" ".$arg_tab";'); // the value becomes part of a file name
    expect(nginx).toContain('"~^[A-Za-z0-9.-]+(:[0-9]+)?$" $http_host;'); // and this one of a tag
    for (const t of cards.map((c) => c.address.split("?tab=")[1]).filter(Boolean)) expect(t).toMatch(/^[a-z]+$/); // the map's own rule
  });
});
