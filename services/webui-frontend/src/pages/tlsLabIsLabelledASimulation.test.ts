/**
 * /tls says what it is before anything is shown, makes no request of its own,
 * loads none of RFC 8448's vectors, finishes a handshake on its first render, and
 * claims nothing its code does not show.
 */
import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";

import { TLS_TABS } from "../lib/labMap";
import { CLIENT_CERTIFICATES } from "../lib/tls/clientAuth";
import TlsLab from "./TlsLab";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("TlsLab.tsx");
const LIB = ["keySchedule.ts", "hybrid.ts", "messages.ts", "handshake.ts", "clientAuth.ts", "firstFlight.ts"].map((f) => read(`../lib/tls/${f}`))
  .concat(read("../lib/cbom/cbom.ts"), read("../components/CbomPanel.tsx"))
  .concat(["../lib/replay/replay.ts", "../lib/replay/tlsSteps.ts", "../components/replay/useReplay.ts",
    "../components/replay/ReplayControls.tsx", "../components/replay/SequenceSvg.tsx"].map(read));
const APP = read("../App.tsx");
const markup = (address = "/tls") => renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [address] }, createElement(TlsLab)));
const shown = () => markup().replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"')
  .replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above every control", () => {
    expect(banner).toMatch(/<b>Simulation, not the running stack\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("Run it again"));
  });

  it("says both ends run here, nothing is sent, and which tab has the record layer", () => {
    expect(banner).toMatch(/Both ends of the handshake run in this tab, with keys made here from fresh random bytes and kept nowhere; nothing is sent/);
    expect(banner).toMatch(/The first tab also seals the messages and a line of data in TLS records and opens them at the other end; the other tabs show the messages before encryption/);
  });

  it("says it cannot tell which group the visitor's own connection used", () => {
    expect(banner).toMatch(/cannot tell which group your own connection to this site used/);
  });
});

describe("the tabs", () => {
  /** Every section of the page, under the tab that draws it: a new one, or one that moves, is named here. */
  const SECTIONS: Record<string, string[]> = {
    handshake: ["Run a handshake", "The handshake, step by step", "The messages", "On the wire: the record layer (RFC 9846 section 5)", "The shared secret", "The client's checks of the server",
      "The client's certificate and its purpose", "The key schedule (RFC 9846 section 7.1), the same on both ends",
      "Traffic keys (RFC 9846 section 7.3, TLS_AES_128_GCM_SHA256)", "Break it", "Does the server's answer fit in what TCP and QUIC let it send first?",
      "A certificate from both ends, over a slow line"],
    retry: ["Which group, and whether to ask again", "A handshake through a HelloRetryRequest, modelled in your browser",
      "What the retry changes in the transcript", "The key schedule after the retry, the same on both ends", "Break the retried handshake"],
    shipped: ["Two Linux systems as shipped: is the key exchange post-quantum?", "Mail servers as shipped: is a mail on its way post-quantum?",
      "Will a server take a post-quantum certificate?", "Whom do they trust? Authorities with P-256", "What does your own site send? Paste what openssl prints"],
    psk: ["An external PSK with a hybrid group (psk_dhe_ke), modelled in your browser", "Who could compute the client's application key",
      "Break the PSK handshake"],
    cbom: ["The handshake as a CBOM (CycloneDX 1.7)", "The page's ML-KEM against this browser's own"],
  };
  const addressOf = (id: string) => (id === "handshake" ? "/tls" : `/tls?tab=${id}`);
  const drawn = (address: string) => markup(address).split('<div role="tabpanel"').slice(1).map((p) => ({
    id: /id="tls-panel-(\w+)"/.exec(p)![1], hidden: / hidden=""/.test(p.slice(0, p.indexOf(">"))),
    titles: [...p.matchAll(/<h3[^>]*>(.*?)<\/h3>/g)].map((m) => m[1].replace(/&#x27;/g, "'")),
  }));

  it.each(TLS_TABS.map((t) => t.id))("%s opens at its address, every section in its tab, and the closed tabs are kept but hidden", (id) => {
    const panels = drawn(addressOf(id));
    // Mounted, all of them: the CBOM and the JSON export hold the first tab's handshake, and each tab's run is there on return.
    expect(Object.fromEntries(panels.map((p) => [p.id, p.titles]))).toEqual(SECTIONS);
    expect(panels.map((p) => p.id)).toEqual(TLS_TABS.map((t) => t.id));
    expect(panels.filter((p) => !p.hidden).map((p) => p.id)).toEqual([id]);
    const tabs = [...markup(addressOf(id)).matchAll(/<button\b([^>]*role="tab"[^>]*)>/g)].map((m) => m[1]);
    expect(tabs.map((t) => t.includes('aria-selected="true"'))).toEqual(TLS_TABS.map((t) => t.id === id));
    expect(tabs.map((t) => t.includes('tabindex="0"'))).toEqual(TLS_TABS.map((t) => t.id === id));
  });

  it("open the first for a query that names none", () => {
    for (const q of ["?tab=", "?tab=cmp", "?seed=7"]) expect(drawn(`/tls${q}`).find((p) => !p.hidden)?.id, q).toBe("handshake");
  });

  it("have the introduction, the label and the exports above them, on every tab", () => {
    for (const { id } of TLS_TABS) {
      const above = markup(addressOf(id)).split('role="tablist"')[0];
      for (const s of ["TLS Lab (the TLS 1.3 key schedule", "Simulation, not the running stack.", "Save artefact:",
        "JSON saves the last handshake of each of the three tabs"]) expect(above, id).toContain(s);
    }
  });

  it("save a PNG of the open tab, its figure where it draws one, and offer WebM and GIF only there", () => {
    const figures = [...PAGE.matchAll(/(\w+): "#(tls-[\w-]+)"/g)].map((m) => [m[1], m[2]]);
    expect(figures).toEqual([["handshake", "tls-sequence"], ["retry", "tls-retry-sequence"], ["shipped", "tls-shipped-lists"], ["psk", "tls-psk-sequence"]]);
    const above = (id: string) => markup(addressOf(id)).split('<div role="tabpanel"')[0]; // the page's own toolbar; a section in a closed tab can have another
    for (const [id, svg] of figures) {
      const panel = markup(addressOf(id)).split(`id="tls-panel-${id}"`)[1].split('<div role="tabpanel"')[0];
      expect(panel, id).toContain(`<svg id="${svg}"`);
      expect(above(id), id).toContain("WebM (HQ)");
    }
    expect(above("cbom")).toContain("CSV");
    expect(above("cbom")).not.toContain("WebM (HQ)");
    // The JSON and the CSV follow the tab with the record too.
    expect(PAGE).toContain('open.id === "shipped" ? () => ({ simulation: "no: measured in the container images of the systems and the runtimes", ...SHIPPED }) : json');
    expect(PAGE).toContain('open.id === "shipped" ? () => SHIPPED.pairs : csvRows');
    expect(PAGE).toMatch(/pngTargetSelector=\{shows \?\? `#tls-panel-\$\{open\.id\}`\} animated=\{!!shows\}/);
  });

  it("fold away the retry's checks and secrets and what CI holds, and say what came of the checks above", () => {
    expect(markup()).not.toMatch(/<details[^>]* open/);
    const said = /All (\d+) checks made pass, the client's and the server's\. The (\d+) checks, one by one/.exec(shown())!;
    expect(said[1]).toBe(said[2]);
    // A retry that fails a check names it, with its end and why, outside the fold.
    expect(read("../components/HelloRetryPanel.tsx")).toMatch(/checks fail: \$\{failing\.map\(\(c\) => `\$\{c\.by\}, \$\{c\.name\} \(\$\{c\.detail\}\)`\)/);
  });

  it("are where the app's own links to /tls lead", () => {
    // The Protocol Lab's names the external PSK; /e2e's guide and the navigation name the handshake, the first tab.
    const links = Object.entries(import.meta.glob("../**/*.{ts,tsx}", { eager: true, query: "?raw", import: "default" }))
      .filter(([f]) => !f.includes(".test.")).flatMap(([f, text]) => [...String(text).matchAll(/to[:=]\s?"(\/tls(?:\?[^"]*)?)"/g)].map((m) => `${f}: ${m[1]}`));
    expect(links.sort()).toEqual(["../App.tsx: /tls", "../components/RelayTrustSection.tsx: /tls?tab=psk", "../lib/labMap.ts: /tls", "./InteropMatrix.tsx: /tls?tab=shipped"]);
  });

  it("are where the documents send a reader for a section", () => {
    const root = (f: string) => read(`../../../../${f}`);
    expect([...root("docs/webui-pages.md").matchAll(/`\/tls\?tab=(\w+)`/g)].map((m) => m[1])).toEqual(TLS_TABS.slice(1).map((t) => t.id));
    // The design's list of what the page does: the section it names, and the tab it sends the reader to.
    const sent = [...root("docs/lab-pki-tls-design.md").replace(/\s+/g, " ").matchAll(/the section "([^"]+)", `\/tls\?tab=(\w+)`/g)].map((m) => [m[2], m[1]]);
    expect(sent.map(([tab]) => tab).sort()).toEqual(["psk", "retry"]);
    for (const [tab, section] of sent) expect(SECTIONS[tab].some((s) => s.startsWith(section)), `${tab}: ${section}`).toBe(true);
  });
});

describe("what it shows", () => {
  it("renders a finished handshake on the server too, both ends agreeing at every step", () => {
    const text = shown();
    for (const h of ["Run a handshake", "The messages", "The shared secret", "The client's checks of the server",
      "The key schedule (RFC 9846 section 7.1), the same on both ends", "Traffic keys", "Break it"]) expect(text).toContain(h);
    expect(text).toContain("64 bytes, the same on both ends: the ML-KEM-768 shared secret");
    expect(text).toMatch(/1216 bytes from byte \d+: 1184 of ML-KEM-768 encapsulation key, then 32 of X25519/);
    expect(text).toMatch(/1120 bytes from byte \d+: 1088 of ML-KEM-768 ciphertext, then 32 of X25519/);
    expect(text).not.toMatch(/\bfails\b|\bdifferent\b|handshake stopped/);
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown()).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("offers each way of breaking it that handshake.ts tests, and a way back", () => {
    for (const m of read("../lib/tls/handshake.ts").matchAll(/\{ id: "([a-z0-9-]+)", label: "([^"]+)"/g)) {
      expect(shown()).toContain(m[2].replace(/'/g, "'"));
    }
    expect(PAGE).toMatch(/Put it back/);
  });
});

describe("the client's certificate (rows 4.4g.54 and 4.4g.55)", () => {
  const text = shown();

  it("offers not asking for one, which it starts with, and each choice clientAuth.ts has", () => {
    expect(markup()).toMatch(/<select aria-label="Client certificate"[^>]*><option value="" selected="">not asked for<\/option>/);
    for (const c of CLIENT_CERTIFICATES) expect(text).toContain(` ${c.label} `);
    expect(text).toContain("On this run the server did not ask for one.");
  });

  it("says what the purpose rests on, where the peers differ, and why it matters, each with its source", () => {
    expect(text).toContain("MUST only be used for a purpose it lists (RFC 5280 section 4.2.1, extended key usage)");
    expect(text).toContain("but Go's alert for serverAuth alone is bad_certificate: row 4.4g.55.");
    expect(text).toContain("The Chrome Root Program Policy (version 1.8, section 1.3.2) requires every subscriber certificate issued on "
      + "or after 15 March 2027 under a root in Chrome's store to assert serverAuth alone");
    expect(text).toContain("Let's Encrypt set 8 July 2026 as the day after which it issues none for clientAuth (its post of 14 May 2025, updated on 16 March 2026).");
  });
});

describe("the server's answer and what TCP and QUIC let it send first (row 4.4g.56)", () => {
  const html = markup();
  const text = shown().slice(shown().indexOf("Does the server's answer fit in what TCP and QUIC let it send first?"));
  const panel = text.slice(0, text.indexOf("no times.") + 9);

  it("waits for the reader to open it, and says what bounds the window and whose setting it is", () => {
    expect(html).toMatch(/<details[^>]*><summary[^>]*>The size of the server&#x27;s answer over X25519MLKEM768/);
    expect(html).not.toContain("The server sends its certificate alone");
    expect(panel).toContain("RFC 6928 section 2 sets its upper bound, 14,600 bytes where a segment carries 1,460. The window is "
      + "a setting of the server's host");
    expect(panel).toContain("until the server has confirmed the client's address, it may send at most three times the bytes it has "
      + "received (RFC 9000 section 8.1). A client's first datagrams have at least 1,200 bytes each (section 14.1), so the limit "
      + "is 3,600 bytes after one and 7,200 after two.");
  });

  it("names what it leaves out, and that a real certificate is larger", () => {
    for (const s of ["TCP, UDP and IP headers", "QUIC's packet headers and transport parameters", "change_cipher_spec", "Certificate Transparency", "OCSP", "session tickets",
      "certificate compression (RFC 8879)", "short names and few extensions; a real one is larger"]) expect(panel).toContain(s);
  });

  it("gives the external report's totals as reported, and claims no time of its own", () => {
    expect(panel).toContain("An external report that CRYPTREC published on 25 December 2026 (CRYPTREC-EX-3602-2026, section 8.3.3)");
    expect(panel).toContain("12,389 bytes with ML-DSA-44, 16,336 with ML-DSA-65 and 21,570 with ML-DSA-87");
    expect(panel).toContain("not reproduced here: this page makes sizes only, no times.");
    expect(panel).not.toMatch(/CRYPTREC's|\d ?(ms|s|milliseconds?|seconds?)\b|round.trip|faster|slower|recommend/i);
  });
});

describe("the figure (docs/lab-diagrams-design.md section 3)", () => {
  it("draws the finished handshake whole before anyone presses Play, as one named image", () => {
    const html = markup();
    expect(html).toMatch(/<svg id="tls-sequence"[^>]*role="img"[^>]*aria-label="The handshake over X25519MLKEM768, step by step"/);
    expect(shown()).toContain("The handshake, step by step");
    expect(shown()).toContain("Step 18 of 18: The server sends application data. The section on the record layer below seals and opens one line of it. "
      + "TLS encrypts it with the sender's application traffic key.");
    // Each end's shared secret, handshake traffic secret and main secret, in this figure (the PSK handshake has its own).
    const figure = html.slice(html.indexOf('<svg id="tls-sequence"'), html.indexOf("</svg>", html.indexOf('<svg id="tls-sequence"')));
    expect(figure.match(/data-lit="true"/g)).toHaveLength(6);
    expect(figure.match(/data-lit="false"/g)).toBeNull();
  });

  it("says which parts are this run's and which are CI's, and that CI does not check this run", () => {
    const text = shown();
    expect(text).toContain("Checked in CI, not on this run");
    expect(text).toContain("Solid: what this tab computed on this run");
    expect(text).toContain("Dashed: what CI checks of the same code, on inputs fixed in its tests, not on this run.");
  });

  it("is what the PNG export captures, and the page keeps WebM and GIF, since the figure moves", () => {
    expect(PAGE).toMatch(/handshake: "#tls-sequence"/);
    expect(PAGE).toMatch(/useReplay\(steps\)/);
    expect(PAGE).not.toMatch(/animated=\{false\}/);
  });
});

describe("the CBOM", () => {
  it("offers the finished handshake as a CycloneDX 1.7 CBOM: the group, its parts, the schedule's algorithms and the suite's", () => {
    const text = shown();
    expect(text).toContain("The handshake as a CBOM (CycloneDX 1.7)");
    expect(text).toContain("Save the handshake as a CycloneDX CBOM");
    expect(text).toMatch(/X25519MLKEM768 combiner — keygen, encapsulate, decapsulate this page's own code/);
    expect(text).toMatch(/ML-KEM-768 kem 3 keygen, encapsulate, decapsulate @noble\/post-quantum \d+\.\d+\.\d+/);
    expect(text).toMatch(/AES-128-GCM ae — encrypt, decrypt @noble\/ciphers/);
    expect(text).toContain("the TLS 1.3 protocol with its cipher suite");
  });

  it("describes only a handshake that finished", () => {
    expect(PAGE).toMatch(/useMemo\(\(\) => \(run\.alert \? undefined : tlsCbom\(run, chain\)\), \[run, chain\]\)/);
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
});

describe("the wording", () => {
  it("does not say validated, certified, compliant or approved, anywhere a reader can see", () => {
    expect(shown()).not.toMatch(/\b(validated|certified|compliant|approved)\b/i);
  });

  it("names its standards", () => {
    for (const s of ["RFC 9846", "RFC 10024", "RFC 8448", "draft-ietf-tls-mldsa"]) expect(PAGE).toContain(s);
  });
});

describe("registration", () => {
  it("is in the sidebar and the router", () => {
    expect(APP).toMatch(/\{ to: "\/tls",\s+label: "TLS Lab" \},\n/);
    expect(APP).toMatch(/<Route path="\/tls" element=\{<TlsLab \/>\} \/>/);
  });
});

describe("on a phone", () => {
  it("lets every table, and the figure, scroll in its own named box", () => {
    const boxes = PAGE.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)!.length;
    expect(boxes).toBe(PAGE.match(/<table/g)!.length + PAGE.match(/<SequenceSvg/g)!.length);
    expect(PAGE).toMatch(/<ScrollRegion aria-label="The handshake, drawn">\s*<div style=\{\{ minWidth: FIGURE_MIN_PX \}\}>\s*<SequenceSvg/);
  });
});

describe("the comparison with the browser's own ML-KEM (row 4.4g.12)", () => {
  it("offers it for ML-KEM-768 and ML-KEM-1024, says it runs in the tab and sends nothing, and names its row", () => {
    const text = shown();
    expect(text).toContain("The page's ML-KEM against this browser's own");
    expect(text).toContain("Compare with this browser's own ML-KEM");
    expect(text).toContain("ML-KEM-768, ML-KEM-1024");
    expect(text).toContain("the same implicit-rejection value");
    expect(text).toContain("The keys are made in this tab and kept nowhere; nothing is sent.");
    expect(text).toContain("4.4g.12");
    expect(markup()).not.toContain("data-browser-crypto");
  });
});

describe("the check against Botan's master (row 4.4g.17)", () => {
  it("is said to be a pre-release check, to be moved to Botan's 3.15.0 tag, beside the 3.14.1 one", () => {
    const text = shown();
    expect(text).toContain("Botan 3.14.1's TLS does not sign with ML-DSA");
    expect(text).toContain("the commit of Botan's master that adds ML-DSA to its TLS, ahead of Botan 3.15.0: row 4.4g.17, "
      + "a pre-release check, to be moved to the 3.15.0 tag once that is released.");
  });
});

describe("the check against NSS 3.135 (row 4.4g.18)", () => {
  it("names NSS's selfserv and the chain it serves", () => {
    expect(shown()).toContain("NSS 3.135's selfserv, Mozilla's TLS code, completes it too, serving the TLS demo's "
      + "ML-DSA-44 end entity and the ML-DSA-65 root that signed it: row 4.4g.18.");
  });
});

describe("the checks against wolfSSL 5.9.6 (rows 4.4g.30 and 4.4g.31)", () => {
  it("names its server, the chain it serves, and its client meeting the page's code as the server", () => {
    expect(shown().replace(/\s+/g, " ")).toContain("A wolfSSL 5.9.6 server completes it with an ML-DSA-87 end entity this "
      + "lab's code made, and wolfSSL's client completes it the other way, with the page's code as the server, checking an "
      + "end entity of each ML-DSA set: rows 4.4g.30 and 4.4g.31.");
  });
});
