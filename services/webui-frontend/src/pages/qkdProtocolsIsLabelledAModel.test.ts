/**
 * /qkd-protocols says what it is before anything runs, makes no request of its
 * own, and keeps to what its sources allow it to say, in each of its three views:
 * discrete variable (DV), continuous variable (CV), and the two compared.
 *
 * The wording rules come from reading the sources in full (docs/keyrate.md
 * section 9): MDI-QKD removes attacks on the measurement unit only, its rate does
 * not beat the repeaterless bound, and a distance means little without its fibre,
 * its key-length regime and its date. Its one input of its own, an MDI relay that
 * fakes announcements (section 9.6), is labelled as the page's model, offers the
 * choices the reference pins, and comes with a note on where monitoring belongs,
 * each line with its sources.
 *
 * The switch between the views draws only the view chosen, which `?view=` names.
 * The CV view describes GG02 as /cv-qkd does (reverse reconciliation, collective
 * attacks, a trusted receiver) and draws /cv-qkd's rate, and the comparison draws
 * its curves with the functions the other two views use; it ranks nothing.
 */
import { describe, expect, it, vi } from "vitest";

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";

// Plotly reads the window as it loads, and a server render has no use for a chart: what each chart
// was given is kept instead, so the series can be held to the functions they should come from.
const plots = vi.hoisted(() => ({ seen: [] as { data: { name: string; x: number[]; y: (number | null)[] }[] }[] }));
vi.mock("react-plotly.js", () => ({
  default: (props: { data: { name: string; x: number[]; y: (number | null)[] }[] }) => { plots.seen.push(props); return null; },
}));

import QkdProtocols from "./QkdProtocols";
import CvQkdLab from "./CvQkdLab";
import Gg02RoundSvg, { GG02_SVG_ID } from "../components/Gg02RoundSvg";
import { COMPARE_FIBRE_LABEL, COMPARE_FIGURE_ID } from "../components/QkdCompareView";
import { CV_FIELDS } from "../components/QkdCvView";
import QkdRoundSvg from "../components/QkdRoundSvg";
import { GG02_DETECTION_NAMES, GG02_PARTS } from "../lib/sim/gg02Round";
import { FINITE_EPS, MDI_DEVIATIONS } from "../lib/sim/finiteProtocolRates";
import { PUBLISHED_RATE_PARAMS } from "../lib/sim/protocolRates";
import golden from "../lib/sim/protocolRatesGolden.json";
import {
  CV_CURVE_NAMES, CV_VIEW_DEFAULTS, DETECTIONS, DV_CURVE_NAMES, FINITE_SIGNALS, QKD_VIEWS, RATE_PROTOCOLS, VIEW_TABS,
  cvCurve, cvLengths, cvReach, dvCurves, dvLengths, onFibre, type QkdView,
} from "../lib/sim/qkdFamilies";

const HERE = new URL(".", import.meta.url).pathname;
const read = (rel: string) => readFileSync(join(HERE, rel), "utf8");
const PAGE = read("QkdProtocols.tsx");
const SVG = read("../components/QkdRoundSvg.tsx");
const ROUNDS = read("../lib/sim/qkdRounds.ts");
const RATES = read("../lib/sim/protocolRates.ts");
const FAMILIES = read("../lib/sim/qkdFamilies.ts");
const CV_VIEW = read("../components/QkdCvView.tsx");
const COMPARE_VIEW = read("../components/QkdCompareView.tsx");
const CV_SVG = read("../components/Gg02RoundSvg.tsx");
const CV_ROUNDS = read("../lib/sim/gg02Round.ts");
const APP = read("../App.tsx");

/** The page as the address `/qkd-protocols<search>` draws it, and the charts that render was given. */
function render(search = ""): { html: string; shown: string; charts: typeof plots.seen } {
  plots.seen.length = 0;
  const html = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [`/qkd-protocols${search}`] }, createElement(QkdProtocols)));
  // The text a reader sees: tags dropped, the server render's character references undone.
  const shown = html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");
  return { html, shown, charts: [...plots.seen] };
}
const VIEW_SEARCH: Record<QkdView, string> = { dv: "", cv: "?view=cv", compare: "?view=compare" };
/** A panel heading each view has and the other two do not. */
const VIEW_PANELS: Record<QkdView, string[]> = {
  dv: ["One round at a time", "Key rate against fibre length (model)", "Twin-field QKD: two lights that meet in the middle (a published experiment, beside the protocol&#x27;s formula)", "Two experiments over fibre in the field (published), beside this page&#x27;s formulas", "The discrete-variable families compared"],
  cv: ["One GG02 round at a time", "GG02 key rate against fibre length (asymptotic model)", "One sender, many users: a key for each from the same light (model)",
    "What the analysis of GG02 covers, and what is not modelled here"],
  compare: ["Key rate against fibre length: DV and CV on the same axes (asymptotic models)",
    "What differs between the two families, as drawn here"],
};

describe("the banner", () => {
  const start = PAGE.indexOf('<div role="note"');
  const banner = PAGE.slice(start, PAGE.indexOf("</div>", start)).replace(/\s+/g, " ");

  it("is rendered unconditionally, above the switch and the controls", () => {
    expect(banner).toMatch(/<b>Model, not measurement\.<\/b>/);
    // The page's own return, at the component's indentation: until 2026-12-13 this looked for the last
    // "return (" of the file, which is a list's inside the page, after the banner, and so checked nothing.
    const body = PAGE.indexOf("\n  return (\n");
    expect(body, "the page's return moved; this check is now vacuous").toBeGreaterThan(-1);
    expect(PAGE.indexOf("\n  return (\n", body + 1)).toBe(-1);
    expect(body).toBeLessThan(start);
    const before = PAGE.slice(body, start);
    expect(before).toContain("<PageHeader");
    expect(before).not.toMatch(/&&|\?/);
    expect(start).toBeLessThan(PAGE.indexOf('role="tablist"'));
    expect(start).toBeLessThan(PAGE.indexOf("▶ Run"));
  });

  it.each(QKD_VIEWS)("is on the page in the %s view, before the view", (view) => {
    const { html } = render(VIEW_SEARCH[view]);
    const note = html.indexOf('<div role="note"');
    expect(note).toBeGreaterThan(-1);
    expect(html.slice(note, note + 400)).toContain("<b>Model, not measurement.</b>");
    expect(note).toBeLessThan(html.indexOf('role="tablist"'));
    expect(note).toBeLessThan(html.indexOf('role="tabpanel"'));
  });

  it("says the continuous-variable round keeps shot noise, and what the cvqkd backend is to these models", () => {
    expect(banner).toMatch(/in each of the three views/);
    expect(banner).toMatch(/the continuous-variable round keeps the shot noise that a coherent state and its measurement always carry/);
    expect(banner).toMatch(/its cvqkd backend computes a simpler form of the GG02 rate on its own/);
  });

  it("says what the page is not", () => {
    expect(banner).toMatch(/idealised, with no loss, noise or eavesdropper/);
    expect(banner).toMatch(/asymptotic except for the dotted ones of the DV view: not measured, not a bound for any real key, and not a prediction for any product/);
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

  it("draws the optics without a round in every part of one: a round can be taken away while its photon is on the way", () => {
    // /bb84: Run or Reset while the replay of a click was in its third part broke the page (2027-01-01).
    for (const protocol of ["bb84", "bbm92", "mdi"] as const) for (const partIndex of [null, 0, 1, 2, 3]) {
      const html = renderToStaticMarkup(createElement(QkdRoundSvg, { protocol, round: null, partIndex, photonRefs: [{ current: null }, { current: null }], compact: false }));
      expect(html, `${protocol}, part ${partIndex}`).toContain("</svg>");
    }
  });

  it("exports the SVG it draws, and that id is unique", () => {
    expect(PAGE).toMatch(/dv: "#qkd-round-svg"/);
    expect(PAGE).toMatch(/pngTargetSelector=\{PNG_TARGET\[view\]\}/);
    expect(SVG).toMatch(/svgId = "qkd-round-svg"/);
    expect(PAGE).not.toMatch(/id="qkd-round-svg"/);
  });

  it("exports the GG02 round in the CV view, which says inside itself that it is idealised", () => {
    expect(PAGE).toMatch(/cv: `#\$\{GG02_SVG_ID\}`/);
    expect(CV_SVG).toMatch(/<svg id=\{GG02_SVG_ID\}/);
    expect(GG02_SVG_ID).toBe("gg02-round-svg");
    for (const compact of [false, true]) {
      for (const detection of DETECTIONS) {
        const html = renderToStaticMarkup(createElement(Gg02RoundSvg, {
          detection, round: null, partIndex: null, pulsesRef: { current: null }, compact,
        }));
        const words = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
        expect(words).toMatch(/Idealised round: no loss, no excess noise, a perfect receiver, no eavesdropper\. Shot noise only\. Not a rate or a security test\./);
        expect(html).toMatch(new RegExp(`aria-label="GG02 with ${detection} detection, one idealised round\\. "`));
        expect(html.match(/id="gg02-round-svg"/g)).toHaveLength(1);
      }
    }
  });

  it("exports the comparison's chart with the statement of what it is, and offers no video of a chart that does not move", () => {
    expect(PAGE).toMatch(/compare: `#\$\{COMPARE_FIGURE_ID\}`/);
    expect(PAGE).toMatch(/animated=\{view !== "compare"\}/);
    expect(PAGE).toMatch(/hasRunControl=\{view !== "compare"\}/);
    const { html } = render("?view=compare");
    const figure = html.indexOf(`<div id="${COMPARE_FIGURE_ID}">`);
    expect(figure).toBeGreaterThan(-1);
    expect(html.slice(figure, figure + 1200)).toMatch(/A model, and not a ranking\./);
    expect(html).not.toMatch(/>\s*WebM \(HQ\)\s*<|>\s*GIF\s*</);
    expect(render("").html).toMatch(/>\s*WebM \(HQ\)\s*</);
    expect(render("?view=cv").html).toMatch(/>\s*GIF\s*</);
  });

  it("names each view's files apart", () => {
    expect(PAGE).toMatch(/dv: "qkd-protocols", cv: "qkd-protocols-cv", compare: "qkd-protocols-compare"/);
  });
});

describe("what it does not do", () => {
  it("makes no request, in any view", () => {
    for (const src of [PAGE, SVG, ROUNDS, RATES, FAMILIES, CV_VIEW, COMPARE_VIEW, CV_SVG, CV_ROUNDS]) {
      expect(src).not.toMatch(/\bfetch\(|WebSocket|XMLHttpRequest|navigator\.sendBeacon|["'`]\/api\//);
    }
  });

  it("keeps no count of bits, which would read as a key", () => {
    expect(PAGE).toMatch(/const ROUNDS_SHOWN = \d+;/);
    expect(CV_VIEW).toMatch(/const CV_ROUNDS_SHOWN = \d+;/);
    for (const src of [PAGE, CV_VIEW, COMPARE_VIEW, CV_ROUNDS]) {
      expect(src).not.toMatch(/\b(totalBits|keyLength|siftedCount|keyBits|keyPool)\b/);
    }
  });

  it("has no eavesdropper control on the rounds", () => {
    for (const src of [PAGE, CV_VIEW, COMPARE_VIEW]) {
      expect(src).not.toMatch(/<(Button|input|select)[^>]*\b(Eve|attack)\b/i);
      expect(src).not.toMatch(/setEve|eveOn|attackOn/);
    }
    // The relay's fake announcements are an input of the rate curves, below the rounds.
    expect(PAGE.indexOf("aria-label={FAKE_RATE_LABEL}")).toBeGreaterThan(PAGE.indexOf('title="Key rate against fibre length'));
  });

  it.each([["the DV view", PAGE], ["the CV view", CV_VIEW]])("starts no frame loop with reduced motion asked for: %s", (_view, src) => {
    expect(src).toMatch(/if \(reduced\) \{ finish\(\); return/);
    const guard = src.indexOf("if (reduced) { finish();");
    expect(guard).toBeLessThan(src.indexOf("requestAnimationFrame(step)"));
  });

  it.each([["the DV view", PAGE], ["the CV view", CV_VIEW]])("freezes on Pause: %s", (_view, src) => {
    expect(src).toMatch(/function pause\(\) \{ setRunning\(false\); stopPlay\(\); \}/);
    expect(src).toMatch(/const stopPlay = \(\) => \{\s*cancelAnimationFrame\(frame\.current\);/);
  });

  it("stops the DV round when the reader leaves the DV view, and the CV round when its view goes", () => {
    expect(PAGE).toMatch(/useEffect\(\(\) => \{\s*if \(view === "dv"\) return;\s*setRunning\(false\);\s*stopPlay\(\);\s*\}, \[view\]\);/);
    // The CV view is unmounted with its round: the effect that plays a round cancels its frame and its timer.
    expect(CV_VIEW).toMatch(/return \(\) => \{ cancelAnimationFrame\(frame\.current\); window\.clearTimeout\(nextRound\.current\); \};/);
  });
});

describe("the wording", () => {
  const text = PAGE.replace(/\/\*[\s\S]*?\*\//g, "");

  it("does not call MDI-QKD immune or side-channel-free", () => {
    expect(text).not.toMatch(/\bimmune\b|side-channel-free|unconditional/i);
    expect(text).toMatch(/This targets attacks on the detectors only: the sources must still be trusted/);
  });

  it.each(QKD_VIEWS)("does not say first, record, compliant or certified, anywhere a reader can see: the %s view", (view) => {
    const { shown } = render(VIEW_SEARCH[view]);
    expect(shown).toContain(VIEW_PANELS[view][0]);
    expect(shown).not.toMatch(/\b(the first|record|compliant|certified|immune|unconditional\w*|side-channel-free)\b/i);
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

  it("keeps GG02 out of the discrete-variable table, and says where it is", () => {
    const { shown } = render("");
    expect(shown).toContain("GG02 and the other continuous-variable protocols are in the CV view.");
    expect(shown).not.toMatch(/individual attacks|Grosshans/);
    // The line that worded GG02 as its 2002 paper analysed it is gone from the page's own table.
    expect(text).not.toMatch(/name: "Continuous-variable: GG02"/);
  });
});

describe("the relay that fakes announcements", () => {
  const text = PAGE.replace(/\/\*[\s\S]*?\*\//g, "");
  const shown = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(QkdProtocols)));
  // renderToStaticMarkup escapes the apostrophe, the one entity this text has.
  const words = shown.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
  const familiesCode = FAMILIES.replace(/\/\*[\s\S]*?\*\//g, "");

  it("offers the choices of p_f whose reach the reference pins, from an honest relay", () => {
    const offered = [...PAGE.matchAll(/\{ value: "([^"]+)", label: "[^"]*" \}/g)].map((m) => Number(m[1]));
    expect(offered).toEqual([0, ...golden.max_distance_km_mdi_fake_announcements.map((r) => r.p_f)]);
    expect(PAGE).toMatch(/useState\("0"\)/);
    expect(shown).toMatch(/<select aria-label="Fake announcements by the MDI relay, per pulse pair \(p_f\)"/);
    expect(shown).toMatch(/<option value="0" selected="">0, an honest relay<\/option>/);
  });

  it("moves the MDI curve and its reach alone, and the reset takes it back to an honest relay", () => {
    // The curves of every view are computed in lib/sim/qkdFamilies.ts, which the page calls with its p_f.
    expect(familiesCode).toMatch(/ratePoint\(name, l, params, relayShare, name === "mdi" \? pF : 0\)/);
    expect(familiesCode).toMatch(/maxDistanceKm\(name, params, relayShare, name === "mdi" \? pF : 0\)/);
    expect(PAGE).toMatch(/dvCurves\(lengths, params, relayShare, pF\)/);
    expect(PAGE).toMatch(/dvReach\(params, relayShare, pF\)/);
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

describe("the finite-key curves", () => {
  const { html, shown, charts } = render("");

  it("offers the choices of signals, and starts and resets at 1e12", () => {
    const select = /<select aria-label="Signals sent, for the dotted finite-key curves"[^>]*>(.*?)<\/select>/.exec(html)![1];
    expect([...select.matchAll(/<option value="([^"]+)"/g)].map((m) => m[1])).toEqual([...FINITE_SIGNALS]);
    expect(select).toContain('<option value="1e12" selected="">1e12</option>');
    expect(PAGE).toMatch(/setFakeRate\("0"\); setSignals\(DEFAULT_FINITE_SIGNALS\);/);
  });

  it("are computed in slices after the page is drawn, dropped while they are, and drawn from the exported numbers", () => {
    // A server render runs no effect: the chart has the three asymptotic curves and the bound.
    expect(charts[0].data).toHaveLength(RATE_PROTOCOLS.length + 1);
    expect(PAGE).toMatch(/useEffect\(\(\) => \{\s*setFinite\(null\);/);
    expect(PAGE).toMatch(/dvFiniteRates\(lengths, params, relayShare, pF, Number\(signals\)\)/);
    expect(PAGE).toMatch(/timer = window\.setTimeout\(slice\);\s*return \(\) => window\.clearTimeout\(timer\);/);
    expect(PAGE).toContain("finite_key: { signals_sent: Number(signals), length_km: lengths, still_being_computed: finite === null, rate_bits_per_signal: finite }");
    expect(PAGE).toContain('[`${name}_finite_rate_bits_per_signal`, finite?.[name][i] ?? ""]');
  });

  it("say what they assume, and that MDI-QKD's is an estimate", () => {
    expect(shown).toMatch(/Dotted: the same three for 1e12 signals sent ?, which are pulses for BB84, pulses of the pair source for BBM92 and pairs of pulses for MDI-QKD/);
    expect(shown).toMatch(/BB84's and BBM92's proofs cover general attacks; BBM92's takes Alice's measurements as ideal ones on a qubit, and whether it holds for this source, which at times emits several pairs, was not checked\. MDI-QKD's curve moves each count by 6\.47 standard deviations, as if the counts were Gaussian, so it is an estimate and not a security bound\./);
    expect(MDI_DEVIATIONS).toBe(6.47);
    expect(FINITE_EPS).toBe(1e-10);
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
    for (const h of ["One round at a time", "Key rate against fibre length", "The discrete-variable families compared"]) {
      expect(html).toContain(h);
    }
    for (const src of [PAGE, CV_VIEW, COMPARE_VIEW]) {
      for (const m of src.matchAll(/minmax\((\d+)px/g)) expect(Number(m[1])).toBeLessThanOrEqual(288);
    }
  });

  it("asks lib/layout.ts about width and motion, with no query of its own", () => {
    expect(PAGE).toMatch(/useNarrowLayout, usePrefersReducedMotion/);
    expect(CV_VIEW).toMatch(/useNarrowLayout, usePrefersReducedMotion/);
    expect(COMPARE_VIEW).toMatch(/useNarrowLayout/);
    for (const src of [PAGE, CV_VIEW, COMPARE_VIEW, CV_SVG]) expect(src).not.toMatch(/matchMedia|max-width|min-width|innerWidth/);
  });

  it("lets every table of the CV view and of the comparison scroll in its own named box", () => {
    // The page itself must not scroll sideways at 320 or 375 px: a table wider than the phone scrolls inside a
    // ScrollRegion, which is a named Tab stop while it does. scripts/webui_layout_sweep.mjs measures each view.
    for (const src of [CV_VIEW, COMPARE_VIEW]) {
      const tables = src.match(/<table/g)!.length;
      expect(tables).toBeGreaterThan(0);
      // The CV view has one box more, for the round's drawing.
      expect(src.match(/<ScrollRegion[^>]*aria-label="[^"]+"/g)).toHaveLength(tables + (src === CV_VIEW ? 1 : 0));
      expect(src.match(/minWidth: narrow \? NARROW_\w+_TABLE_MIN_PX : undefined/g)).toHaveLength(tables);
    }
    // A select or an input may not be wider than its column on a phone.
    expect(CV_VIEW).toMatch(/<select aria-label="Detection" value=\{detection\} style=\{\{ maxWidth: "100%", minWidth: 0 \}\}/);
  });
});

describe("the switch between the three views", () => {
  const tabsOf = (html: string) => [...html.matchAll(/<button type="button" role="tab" id="qkd-tab-(\w+)"([^>]*)>([^<]+)<\/button>/g)]
    .map((m) => ({ view: m[1], attributes: m[2], text: m[3] }));

  it.each(QKD_VIEWS)("is a labelled tab list of three tabs, each named by its text, in the %s view", (view) => {
    const { html } = render(VIEW_SEARCH[view]);
    expect(html.match(/role="tablist"/g)).toHaveLength(1);
    expect(html).toMatch(/<div role="tablist" aria-label="Protocol family"/);
    const tabs = tabsOf(html);
    expect(tabs.map((t) => t.view)).toEqual([...QKD_VIEWS]);
    expect(tabs.map((t) => t.text)).toEqual(QKD_VIEWS.map((v) => VIEW_TABS[v]));
    for (const t of tabs) {
      const chosen = t.view === view;
      // The chosen tab alone is selected, alone takes a Tab stop, and alone names the panel, which exists.
      expect(t.attributes).toContain(`aria-selected="${chosen}"`);
      expect(t.attributes).toContain(`tabindex="${chosen ? 0 : -1}"`);
      expect(/aria-controls="qkd-view"/.test(t.attributes)).toBe(chosen);
      expect(t.attributes).not.toMatch(/aria-label/);
    }
    expect(html.match(/role="tabpanel"/g)).toHaveLength(1);
    expect(html).toContain(`<div role="tabpanel" id="qkd-view" aria-labelledby="qkd-tab-${view}">`);
  });

  it.each(QKD_VIEWS)("draws the %s view's panels and none of the other two's", (view) => {
    const { html } = render(VIEW_SEARCH[view]);
    const headings = [...html.matchAll(/<h3[^>]*>([^<]+)<\/h3>/g)].map((m) => m[1]);
    expect(headings).toEqual(VIEW_PANELS[view]);
    for (const other of QKD_VIEWS.filter((v) => v !== view)) {
      for (const h of VIEW_PANELS[other]) expect(html).not.toContain(`>${h}<`);
    }
    // One round's drawing at most, and the one that belongs to the view.
    expect(html.includes('id="qkd-round-svg"')).toBe(view === "dv");
    expect(html.includes('id="gg02-round-svg"')).toBe(view === "cv");
    expect(html.includes(`id="${COMPARE_FIGURE_ID}"`)).toBe(view === "compare");
    expect(html.includes("▶ Run")).toBe(view !== "compare");
  });

  it("shows the DV view for a bare address and for a view it does not know", () => {
    const bare = render("").html;
    for (const search of ["?view=dv", "?view=", "?view=all", "?seed=7", "?view=CV"]) {
      expect(tabsOf(render(search).html).find((t) => /aria-selected="true"/.test(t.attributes))?.view, search).toBe("dv");
    }
    expect(render("?view=dv").html).toBe(bare);
    expect(tabsOf(render("?seed=7&view=compare").html).find((t) => /aria-selected="true"/.test(t.attributes))?.view).toBe("compare");
  });

  it("keeps the view in the address, moves with the keys of a tab list, and takes focus to the tab it chooses", () => {
    expect(PAGE).toMatch(/const view = viewFromQuery\(query\.get\(VIEW_PARAM\)\);/);
    expect(PAGE).toMatch(/const pickView = \(v: QkdView\) => \{ if \(v !== view\) setQuery\(queryForView\(query, v\)\); \};/);
    expect(PAGE).toMatch(/<div role="tablist" aria-label="Protocol family" onKeyDown=\{onTabKey\}/);
    expect(PAGE).toMatch(/const to = viewAfterKey\(view, e\.key\);\s*if \(to === null\) return;\s*e\.preventDefault\(\);\s*pickView\(to\);\s*tabs\.current\[to\]\?\.focus\(\);/);
    expect(PAGE).toMatch(/onClick=\{\(\) => pickView\(v\)\}/);
  });

  it("draws only the chosen view: the other two are not in the page's tree", () => {
    expect(PAGE).toMatch(/\{view === "cv" && <QkdCvView /);
    expect(PAGE).toMatch(/\{view === "compare" && \(\s*<QkdCompareView /);
    expect(PAGE).toMatch(/\{view === "dv" && \(<>/);
  });
});

describe("the continuous-variable view", () => {
  const { html, shown, charts } = render("?view=cv");
  const cvQkd = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(CvQkdLab)));

  it("draws /cv-qkd's rate without classical channels, and ends where /cv-qkd's curve ends", () => {
    expect(shown).toMatch(/GG02, homodyne detection: longest fibre with key, this model \(km\) 50\.67/);
    expect(shown).toMatch(/GG02, heterodyne detection: longest fibre with key, this model \(km\) 43\.21/);
    expect(cvReach(CV_VIEW_DEFAULTS)).toEqual({ homodyne: 50.67, heterodyne: 43.21 });
    // /cv-qkd's own card, on its tab D, at the same parameters.
    const curves = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: ["/cv-qkd?tab=d"] }, createElement(CvQkdLab)));
    expect(curves.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ")).toMatch(/Longest fibre with key, no classical channel, this model \(km\) 50\.67/);
    // The chart's two curves are the functions' values, a point without key left out of the line.
    expect(charts).toHaveLength(1);
    const km = cvLengths();
    for (const d of DETECTIONS) {
      const series = charts[0].data.find((s) => s.name === CV_CURVE_NAMES[d])!;
      expect(series.x).toEqual(km);
      expect(series.y).toEqual(cvCurve(d, km, CV_VIEW_DEFAULTS).map((r) => (r > 0 ? r : null)));
      expect(series.y.filter((y) => y !== null).length).toBeGreaterThan(40);
    }
    expect(charts[0].data.map((s) => s.name)).toEqual([...DETECTIONS.map((d) => CV_CURVE_NAMES[d]), "Repeaterless bound, fibre only"]);
  });

  it("takes the inputs /cv-qkd takes, under /cv-qkd's labels and limits, and names the receivers as it does", () => {
    for (const f of CV_FIELDS) {
      // The server render writes an apostrophe as a character reference.
      const label = f.label.replace(/'/g, "&#x27;").replace(/[()]/g, "\\$&");
      const input = new RegExp(`<input aria-label="${label}" type="number" min="${f.min}" max="${f.max}" step="${f.step}" value="${CV_VIEW_DEFAULTS[f.key]}"/>`);
      expect(html, f.label).toMatch(input);
      expect(cvQkd, f.label).toMatch(input);
    }
    expect(CV_FIELDS.map((f) => f.key)).toEqual(["vA", "eta", "vEl", "xi0", "beta", "alphaDbPerKm"]);
    // /cv-qkd has each of the six once. Since its run (2026-12-13) the receiver's five are set with the run, at the
    // top of the page, and the fibre's loss in the panel under it: wherever they sit, they are these inputs.
    const runPanel = cvQkd.indexOf("The run: symbols to key, block by block (simulated)");
    const fibrePanel = cvQkd.indexOf("The fibre and its classical channels");
    expect(runPanel).toBeGreaterThan(-1);
    expect(fibrePanel).toBeGreaterThan(runPanel);
    for (const f of CV_FIELDS) {
      const label = f.label.replace(/'/g, "&#x27;").replace(/[()]/g, "\\$&");
      const at = [...cvQkd.matchAll(new RegExp(`<input aria-label="${label}"`, "g"))].map((m) => m.index!);
      expect(at, f.label).toHaveLength(1);
      if (f.key === "alphaDbPerKm") {
        expect(at[0], f.label).toBeGreaterThan(fibrePanel);
      } else {
        expect(at[0], f.label).toBeGreaterThan(runPanel);
        expect(at[0], f.label).toBeLessThan(fibrePanel);
      }
    }
    // The view has no input of /cv-qkd's run: no length, no block, no share disclosed, no failure probability.
    expect(html).not.toMatch(/aria-label="(Fibre length for the run|Symbols in a block|Share of a block disclosed|Failure probability)/);
    for (const d of DETECTIONS) {
      const option = `<option value="${d}"${d === "homodyne" ? ' selected=""' : ""}>${GG02_DETECTION_NAMES[d]}</option>`;
      expect(html).toContain(option);
      expect(cvQkd).toContain(option);
    }
  });

  it("describes GG02 at /cv-qkd's level: reverse reconciliation, collective attacks, a trusted receiver", () => {
    expect(shown).toMatch(/asymptotic, under collective attacks, with reverse reconciliation at the efficiency set above, the receiver's efficiency and electronic noise trusted, and the channel's excess noise counted as the eavesdropper's/);
    expect(shown).toMatch(/GG02 as drawn here: Gaussian-modulated coherent states, a homodyne or a heterodyne receiver Reverse reconciliation, collective attacks, the asymptotic limit, and a receiver whose efficiency and electronic noise are trusted/);
    // /cv-qkd's banner says the same of the same rate.
    expect(cvQkd.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " "))
      .toMatch(/asymptotic GG02 key rate with reverse reconciliation under collective attacks, the receiver's efficiency and electronic noise trusted/);
    expect(shown).toMatch(/Variances are in shot-noise units \(SNU\), the excess noise is referred to the channel input, and a rate is in bits per symbol\./);
  });

  it("gives the 2002 paper's analysis as the 2002 paper's, and each later step with its own source", () => {
    const rows = [...html.matchAll(/<tr><td[^>]*>([^<]+)<\/td><td[^>]*>([^<]+)<\/td><td[^>]*><a href="([^"]+)"[^>]*>([^<]+)<\/a><\/td><\/tr>/g)]
      .map((m) => ({ what: m[1], covers: m[2].replace(/&#x27;/g, "'"), url: m[3], ref: m[4] }));
    expect(rows.map((r) => r.what)).toEqual([
      "GG02 as drawn here: Gaussian-modulated coherent states, a homodyne or a heterodyne receiver",
      "GG02 as proposed in 2002", "Reverse reconciliation", "No switching: both quadratures measured",
      "Not modelled here: discrete modulation", "Not modelled here: CV-MDI",
    ]);
    expect(rows.map((r) => [r.ref, r.url])).toEqual([
      ["Fossier et al., J. Phys. B 42, 114014 (2009), section II", "https://arxiv.org/abs/0812.4314"],
      ["Grosshans and Grangier, PRL 88, 057902 (2002)", "https://arxiv.org/abs/quant-ph/0109084"],
      ["Grosshans et al., Nature 421, 238 (2003)", "https://arxiv.org/abs/quant-ph/0312016"],
      ["Weedbrook et al., PRL 93, 170504 (2004)", "https://arxiv.org/abs/quant-ph/0405105"],
      ["Lin, Upadhyaya and Lütkenhaus, Phys. Rev. X 9, 041064 (2019)", "https://arxiv.org/abs/1905.10896"],
      ["Pirandola et al., Nat. Photon. 9, 397 (2015)", "https://arxiv.org/abs/1312.4104"],
    ]);
    // Individual attacks and the 50 % limit belong to the 2002 and 2003 lines, and to no other.
    expect(rows[1].covers).toBe("Individual attacks, with direct reconciliation, at a line transmission above 50 %");
    expect(rows[2].covers).toMatch(/lifts the 50 % limit: in principle any line transmission, shown at the time against Gaussian individual attacks/);
    expect(rows[0].covers).not.toMatch(/individual|50 %/);
    for (const r of rows.slice(3)) expect(r.covers).not.toMatch(/individual/);
    // The reach the first line quotes is the functions', at the published parameters.
    expect(rows[0].covers).toContain(`the key ends at ${cvReach(CV_VIEW_DEFAULTS).homodyne} km (homodyne) and ${cvReach(CV_VIEW_DEFAULTS).heterodyne} km (heterodyne) of ${CV_VIEW_DEFAULTS.alphaDbPerKm} dB/km fibre`);
    expect(rows[0].covers).toContain(`with ${CV_VIEW_DEFAULTS.xi0} SNU of excess noise and an efficiency of ${CV_VIEW_DEFAULTS.beta}`);
  });

  it("lists a round's parts from modulation to privacy amplification, and says which the page does not run", () => {
    const items = [...html.matchAll(/<li[^>]*>(\d+)\. ([^<]+)(<div[^>]*>([^<]+)<\/div>)?<\/li>/g)].map((m) => ({ n: Number(m[1]), label: m[2], note: m[4] ?? "" }));
    expect(items.map((i) => i.n)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(items.map((i) => i.label)).toEqual([...GG02_PARTS.homodyne]);
    expect(items.map((i) => i.note)).toEqual(["", "", "", "", ...Array(3).fill("over many rounds; not run here")]);
    expect(shown).toMatch(/Over many rounds, and not run here\. Parameter estimation: .* Reverse reconciliation: Bob's values are the reference.* Privacy amplification: .*\(Laudenbach et al\. 2018, sections 3\.1 and 3\.2\)\./);
    expect(shown).toMatch(/After a homodyne round Bob says which quadrature he measured and Alice sets her other value aside; after a heterodyne round nothing is set aside\./);
  });

  it("gives the idealised round's own information from the rate formula, and nothing to an eavesdropper", () => {
    expect(shown).toMatch(/I\(A:B\) = 1\.730 bits per symbol at V_A = 10 with homodyne detection, and the eavesdropper χ\(B:E\) = 0\.000/);
    expect(CV_VIEW).toMatch(/gg02Terms\(params\.vA, 1, 0, 1, 0, params\.beta, detection\)/);
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });

  it("computes nothing of its own: the rate is cvqkdWdm.ts's, through qkdFamilies.ts", () => {
    for (const src of [CV_VIEW, COMPARE_VIEW, CV_SVG]) {
      const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(?<!:)\/\/[^\n]*/g, "");
      expect(code).not.toMatch(/Math\.log2|Math\.log\(|Math\.exp\(/);
    }
    expect(FAMILIES.replace(/\/\*[\s\S]*?\*\//g, "")).not.toMatch(/Math\.(log|exp|sqrt|pow)/);
    expect(FAMILIES).toMatch(/lengths\.map\(\(l\) => rateAt\(\{ \.\.\.params, detection \}, l, false\)\)/);
    expect(FAMILIES).toMatch(/cvMaxDistanceKm\(\{ \.\.\.params, detection \}, false\)/);
  });
});

describe("the comparison", () => {
  const { html, shown, charts } = render("?view=compare");
  const dvCharts = render("").charts;
  const cvCharts = render("?view=cv").charts;

  it("draws one chart: the three DV curves, GG02's two, and the bound the page draws", () => {
    expect(charts).toHaveLength(1);
    expect(charts[0].data.map((s) => s.name)).toEqual([
      ...RATE_PROTOCOLS.map((p) => `DV: ${DV_CURVE_NAMES[p]}`), ...DETECTIONS.map((d) => `CV: ${CV_CURVE_NAMES[d]}`),
      "Repeaterless bound, fibre only",
    ]);
  });

  it("draws each DV curve with the function, and the values, that the DV view draws", () => {
    const km = dvLengths();
    const curves = dvCurves(km, PUBLISHED_RATE_PARAMS, 0.5, 0);
    expect(dvCharts).toHaveLength(1);
    for (const p of RATE_PROTOCOLS) {
      const here = charts[0].data.find((s) => s.name === `DV: ${DV_CURVE_NAMES[p]}`)!;
      const there = dvCharts[0].data.find((s) => s.name === DV_CURVE_NAMES[p])!;
      expect(here.x).toEqual(km);
      expect(here.y).toEqual(curves[p].map((c) => (c.rate > 0 ? c.rate : null)));
      expect(here.y).toEqual(there.y);
      expect(here.x).toEqual(there.x);
    }
    // And the bound is the DV view's own.
    expect(charts[0].data.at(-1)!.y).toEqual(dvCharts[0].data.at(-1)!.y);
  });

  it("draws each CV curve with the function the CV view draws, over the comparison's one fibre", () => {
    const km = cvLengths();
    const here = onFibre(CV_VIEW_DEFAULTS, PUBLISHED_RATE_PARAMS.alphaDbPerKm);
    for (const d of DETECTIONS) {
      const series = charts[0].data.find((s) => s.name === `CV: ${CV_CURVE_NAMES[d]}`)!;
      expect(series.x).toEqual(km);
      expect(series.y).toEqual(cvCurve(d, km, here).map((r) => (r > 0 ? r : null)));
      // The CV view's own curve is the same function over its own fibre, so it differs only by the fibre.
      const own = cvCharts[0].data.find((s) => s.name === CV_CURVE_NAMES[d])!;
      expect(own.y).toEqual(cvCurve(d, km, CV_VIEW_DEFAULTS).map((r) => (r > 0 ? r : null)));
      expect(series.y).not.toEqual(own.y);
      expect(series.y[0]).toBe(own.y[0]); // at 0 km no fibre has been crossed
    }
    expect(COMPARE_VIEW).toMatch(/const cvHere = useMemo\(\(\) => onFibre\(cvParams, alpha\), \[cvParams, alpha\]\);/);
    expect(COMPARE_VIEW).toMatch(/dvCurves\(dvKm, dvParams, relayShare, pF\)/);
    expect(COMPARE_VIEW).toMatch(/cvCurve\(d, cvKm, cvHere\)/);
  });

  it("gives each curve's reach beside what it assumes, and both families' reach as their own views give it", () => {
    for (const [name, km] of [["DV: BB84, decoy states", "159.6"], ["DV: BBM92, thermal PDC source", "310.8"], ["DV: MDI-QKD, decoy states", "232.1"],
      ["CV: GG02, homodyne detection", "53.21"], ["CV: GG02, heterodyne detection", "45.37"]]) {
      // Within the curve's own row: the reach is its last cell.
      expect(html).toMatch(new RegExp(`<tr><td[^>]*>${name.replace(/[()]/g, "\\$&")}</td>(?:(?!</tr>).)*<td[^>]*>${km.replace(".", "\\.")}</td></tr>`));
    }
    expect(shown).toMatch(/The CV view keeps a fibre of its own, 0\.21 dB\/km, over which its curves end at 50\.67 km \(homodyne\) and 43\.21 km \(heterodyne\); over the 0\.2 dB\/km of this chart they end at 53\.21 and 45\.37 km\./);
    expect(html).toMatch(new RegExp(`<input aria-label="${COMPARE_FIBRE_LABEL.replace(/[()]/g, "\\$&")}" type="number" min="0" step="0.01" value="0.2"/>`));
  });

  it("states the units plainly, what each curve assumes, and that it is a model", () => {
    expect(shown).toMatch(/A model, and not a ranking\. Every curve is an asymptotic formula at the parameters listed under the chart, over one fibre of 0\.2 dB\/km\. Nothing here is measured/);
    expect(shown).toMatch(/Units\. The discrete-variable \(DV\) curves are in bits per pulse, the continuous-variable \(CV\) curves in bits per symbol, and the dashed bound in bits per use of the channel\. Clock rates, in pulses or symbols per second, differ from system to system and are not compared: no curve here is a rate per second\./);
    const unit = (name: string) => new RegExp(`<tr><td[^>]*>${name}</td><td[^>]*>([^<]+)</td><td[^>]*>([^<]+)</td><td[^>]*>([^<]+)</td>`).exec(html)!;
    for (const p of RATE_PROTOCOLS) {
      const row = unit(`DV: ${DV_CURVE_NAMES[p]}`);
      expect(row[1]).toBe("bits per pulse");
      expect(row[2]).toMatch(/^Asymptotic, /);
      expect(row[3]).toMatch(/detector efficiency 0\.145, background 0\.000003 per detector and pulse, misalignment 0\.015, error-correction inefficiency f = 1\.16/);
    }
    for (const d of DETECTIONS) {
      const row = unit(`CV: ${CV_CURVE_NAMES[d]}`);
      expect(row[1]).toBe("bits per symbol");
      expect(row[2].replace(/&#x27;/g, "'")).toBe("Asymptotic, collective attacks, reverse reconciliation, the receiver's efficiency and electronic noise trusted (Fossier et al., 2009)");
      expect(row[3]).toMatch(/V_A = 10 SNU, receiver efficiency 0\.426 and electronic noise 0\.01 SNU, excess noise 0\.01 SNU at the channel input, β = 0\.9; V_A the same at every length, no classical channel in the fibre/);
    }
  });

  it("says what differs, line by line, for both families", () => {
    const start = html.indexOf(">What differs between the two families, as drawn here<");
    const rows = [...html.slice(start).matchAll(/<tr><th scope="row"[^>]*>([^<]+)<\/th>/g)].map((m) => m[1]);
    expect(rows).toEqual(["What carries the key", "Detectors", "What Alice and Bob estimate", "Sifting", "Reconciliation",
      "What the analysis behind the curve covers", "Unit of the curve", "Elsewhere on this site"]);
    expect(shown).toMatch(/Single-photon detectors, which click or do not/);
    expect(shown).toMatch(/A coherent receiver, a local oscillator and photodiodes, that measures one quadrature \(homodyne\) or both \(heterodyne\)/);
    expect(shown).toMatch(/Reverse reconciliation: Bob's values are the reference/);
    expect(shown).toMatch(/The asymptotic rate under collective attacks, for a Gaussian modulation and a trusted receiver\./);
    for (const to of ["/bb84", "/physics", "/cv-qkd"]) expect(html.slice(start)).toContain(`href="${to}"`);
  });

  it("ranks nothing and advises nothing", () => {
    expect(shown).toMatch(/What differs, and not which to choose/);
    // In the view's own words, the banner and the header aside.
    const view = html.slice(html.indexOf('role="tabpanel"')).replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
    expect(view).not.toMatch(/\b(better|best|worse|worst|superior|inferior|outperforms?|beats?|wins?|winner|advantages?|faster|slower|should|must|prefer\w*|recommend\w*|suited|ideal)\b/i);
    expect(view).toMatch(/not about protocols, families or products/);
  });

  it("draws no NaN, undefined, Infinity or [object ...]", () => {
    expect(shown).not.toMatch(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object /);
  });
});
