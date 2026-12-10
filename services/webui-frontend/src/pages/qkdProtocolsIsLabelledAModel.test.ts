/**
 * /qkd-protocols says what it is before anything runs, makes no request of its
 * own, and keeps to what its sources allow it to say.
 *
 * The wording rules come from reading the sources in full (docs/keyrate.md
 * section 9): MDI-QKD removes attacks on the measurement unit only, its rate does
 * not beat the repeaterless bound, and a distance means little without its fibre,
 * its key-length regime and its date. Its one input of its own, an MDI relay that
 * fakes announcements (section 9.6), is labelled as the page's model, offers the
 * choices the reference pins, and comes with a note on where monitoring belongs,
 * each line with its sources.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

// Plotly reads the window as it loads, and a server render has no use for a chart.
vi.mock("react-plotly.js", () => ({ default: () => null }));

import QkdProtocols from "./QkdProtocols";
import QkdRoundSvg from "../components/QkdRoundSvg";
import golden from "../lib/sim/protocolRatesGolden.json";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("QkdProtocols.tsx");
const SVG = read("../components/QkdRoundSvg.tsx");
const ROUNDS = read("../lib/sim/qkdRounds.ts");
const RATES = read("../lib/sim/protocolRates.ts");
const APP = read("../App.tsx");

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above the controls", () => {
    expect(banner).toMatch(/<b>Model, not measurement\.<\/b>/);
    const before = PAGE.slice(PAGE.lastIndexOf("  return ("), start);
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf("▶ Run"));
  });

  it("says what the page is not", () => {
    expect(banner).toMatch(/idealised, with no loss, noise or eavesdropper/);
    expect(banner).toMatch(/not measured, not a finite-key bound, and not a prediction for any product/);
    expect(banner).toMatch(/no MDI-QKD or BBM92 backend, and no key from these models reaches it/);
  });

  it("names the one input that is the page's own, before anything runs", () => {
    expect(banner).toMatch(/One input is this page's own addition, not a cited result: an MDI relay that fakes announcements, which can only lower the MDI curve\./);
  });
});

describe("what an export carries", () => {
  it("says inside the SVG that the round is idealised", () => {
    expect(SVG).toMatch(/Idealised round: no loss, no noise, no eavesdropper\. Not a rate or a security test\./);
    const html = renderToStaticMarkup(createElement(QkdRoundSvg, {
      protocol: "mdi", round: null, partIndex: null, photonRefs: [{ current: null }, { current: null }], compact: false,
    }));
    expect(html.indexOf("Idealised round")).toBeLessThan(html.indexOf("</svg>"));
  });

  it("exports the SVG it draws, and that id is unique", () => {
    expect(PAGE).toMatch(/pngTargetSelector="#qkd-round-svg"/);
    expect(SVG).toMatch(/id="qkd-round-svg"/);
    expect(PAGE).not.toMatch(/id="qkd-round-svg"/);
  });
});

describe("what it does not do", () => {
  it("makes no request", () => {
    for (const src of [PAGE, SVG, ROUNDS, RATES]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("keeps no count of bits, which would read as a key", () => {
    expect(PAGE).toMatch(/const ROUNDS_SHOWN = \d+;/);
    expect(PAGE).not.toMatch(/\b(totalBits|keyLength|siftedCount|keyBits)\b/);
  });

  it("has no eavesdropper control on the rounds", () => {
    expect(PAGE).not.toMatch(/<(Button|input|select)[^>]*\b(Eve|attack)\b/i);
    expect(PAGE).not.toMatch(/setEve|eveOn|attackOn/);
    // The relay's fake announcements are an input of the rate curves, below the rounds.
    expect(PAGE.indexOf("aria-label={FAKE_RATE_LABEL}")).toBeGreaterThan(PAGE.indexOf('title="Key rate against fibre length'));
  });

  it("starts no frame loop with reduced motion asked for", () => {
    expect(PAGE).toMatch(/if \(reduced\) \{ finish\(\); return/);
    const guard = PAGE.indexOf("if (reduced) { finish();");
    expect(guard).toBeLessThan(PAGE.indexOf("requestAnimationFrame(step)"));
  });

  it("freezes on Pause", () => {
    expect(PAGE).toMatch(/function pause\(\) \{ setRunning\(false\); stopPlay\(\); \}/);
    expect(PAGE).toMatch(/const stopPlay = \(\) => \{\s*cancelAnimationFrame\(frame\.current\);/);
  });
});

describe("the wording", () => {
  const text = PAGE.replace(/\/\*[\s\S]*?\*\//g, "");

  it("does not call MDI-QKD immune or side-channel-free", () => {
    expect(text).not.toMatch(/\bimmune\b|side-channel-free|unconditional/i);
    expect(text).toMatch(/This targets attacks on the detectors only: the sources must still be trusted/);
  });

  it("does not say first, record, compliant or certified, anywhere a reader can see", () => {
    const shown = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(QkdProtocols))).replace(/<[^>]+>/g, " ");
    expect(shown).toContain("The families compared");
    expect(shown).not.toMatch(/\b(the first|record|compliant|certified)\b/i);
  });

  it("says MDI's rate does not beat the bound, and twin-field is not point-to-point", () => {
    expect(text).toMatch(/It does not beat the repeaterless bound/);
    expect(text).toMatch(/It is not point-to-point/);
  });

  it("labels every long-distance result with its fibre and its key-length regime", () => {
    for (const [what, how] of [["1002 km", "asymptotic"], ["404 km", "finite key"], ["253.9 km", "deployed"], ["508.16 km", "spools"], ["11 km", "spools"]]) {
      const line = text.split("\n").find((l) => l.includes(what));
      expect(line, what).toBeDefined();
      expect(line!, what).toContain(how);
    }
  });

  it("does not present the 2610.11428 result as new, or at all", () => {
    expect(text).not.toContain("2610.11428");
  });

  it("names its sources", () => {
    for (const s of ["PRL 108, 130503", "PRA 86, 062319", "PRA 76, 012307", "PRL 94, 230504", "Nat. Commun. 8, 15043"]) {
      expect(text).toContain(s);
    }
  });
});

describe("the relay that fakes announcements", () => {
  const text = PAGE.replace(/\/\*[\s\S]*?\*\//g, "");
  const shown = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(QkdProtocols)));
  // renderToStaticMarkup escapes the apostrophe, the one entity this text has.
  const words = shown.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");

  it("offers the choices of p_f whose reach the reference pins, from an honest relay", () => {
    const offered = [...PAGE.matchAll(/\{ value: "([^"]+)", label: "[^"]*" \}/g)].map((m) => Number(m[1]));
    expect(offered).toEqual([0, ...golden.max_distance_km_mdi_fake_announcements.map((r) => r.p_f)]);
    expect(PAGE).toMatch(/useState\("0"\)/);
    expect(shown).toMatch(/<select aria-label="Fake announcements by the MDI relay, per pulse pair \(p_f\)"/);
    expect(shown).toMatch(/<option value="0" selected="">0, an honest relay<\/option>/);
  });

  it("moves the MDI curve and its reach alone, and the reset takes it back to an honest relay", () => {
    expect(PAGE).toMatch(/ratePoint\(name, l, params, relayShare, name === "mdi" \? pF : 0\)/);
    expect(PAGE).toMatch(/maxDistanceKm\(name, params, relayShare, name === "mdi" \? pF : 0\)/);
    expect(PAGE).toMatch(/setRelayShare\(0\.5\); setFakeRate\("0"\);/);
    for (const exported of ["mdi_fake_announcements_per_pulse_pair: pF", "fake announcements per pulse pair (this page's model): ${pF}"]) {
      expect(PAGE).toContain(exported);
    }
  });

  it("says in plain words why the key can only shrink", () => {
    expect(words).toContain("A relay that fakes announcements is this page's own model, not a cited result.");
    expect(words).toContain("Why the key can only shrink as p_f grows");
    expect(words).toContain("because the binary entropy curves downward, the mixture keeps no more secret bits than the honest events alone");
    expect(words).toContain("the rate falls by at least f × p_f, and so does its best value");
  });

  it("says where monitoring belongs, in three lines, each with its sources", () => {
    const start = shown.indexOf('<section aria-label="Where monitoring belongs"');
    expect(start).toBeGreaterThan(-1);
    const box = shown.slice(start, shown.indexOf("</section>", start));
    expect(box.match(/<li>/g)).toHaveLength(3);
    const lines = box.split("<li>").slice(1)
      .map((l) => l.replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'").replace(/\s+/g, " ").trim());
    expect(lines[0]).toMatch(/^ ?At the relay, the protocol is the monitor\..*shows up as a form of ordinary eavesdropping.*safeguarding the two transmitters \(ETSI White Paper No\. 27, 2018\)\./);
    for (const ref of ["Huang et al., Phys. Rev. Applied 12, 064043 (2019), arXiv:1902.09792",
      "Lucamarini et al., Phys. Rev. X 5, 031030 (2015), arXiv:1506.01989",
      "Zhang et al., PRX Quantum 2, 030304 (2021), arXiv:2012.08702"]) {
      expect(lines[1]).toContain(ref);
    }
    expect(lines[1]).toMatch(/^ ?At each sender\./);
    expect(lines[2]).toMatch(/^ ?Where no monitor helps\..*denial of service.*must be authentic.*2-universal hashing.*\(ETSI White Paper No\. 27, 2018\)\./);
    for (const id of ["1902.09792", "1506.01989", "2012.08702"]) {
      expect(box).toContain(`href="https://arxiv.org/abs/${id}"`);
    }
    expect(box).toContain('href="https://www.etsi.org/images/files/ETSIWhitePapers/etsi_wp27_qkd_imp_sec_FINAL.pdf"');
  });

  it("does not cite arXiv:2607.01989", () => {
    expect(text).not.toContain("2607.01989");
  });
});

describe("registration", () => {
  it("is in the sidebar and the router", () => {
    expect(APP).toMatch(/\{ to: "\/qkd-protocols", label: "QKD Protocols" \}/);
    expect(APP).toMatch(/<Route path="\/qkd-protocols" element=\{<QkdProtocols \/>\} \/>/);
  });
});

describe("on a phone and on a desk", () => {
  it("renders on the server with its panels and no sideways template wider than a phone", () => {
    const html = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(QkdProtocols)));
    for (const h of ["One round at a time", "Key rate against fibre length", "The families compared"]) {
      expect(html).toContain(h);
    }
    for (const m of PAGE.matchAll(/minmax\((\d+)px/g)) expect(Number(m[1])).toBeLessThanOrEqual(288);
  });

  it("asks lib/layout.ts about width and motion, with no query of its own", () => {
    expect(PAGE).toMatch(/useNarrowLayout, usePrefersReducedMotion/);
    expect(PAGE).not.toMatch(/matchMedia|max-width|min-width|innerWidth/);
  });
});
