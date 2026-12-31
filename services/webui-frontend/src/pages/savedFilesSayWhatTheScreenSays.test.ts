/**
 * What a page saves is what it shows, and says what it is.
 *
 * On 2026-12-30 every use of the export toolbar was read against its page: files gave a setting newer than the rounds
 * they held, one time as a median and two percentiles, a paper as the source of spectra computed here, and the numbers
 * of another tab than the figure's. The toolbar is replaced here by one that keeps what a page gives it, so the page's
 * own providers are run. scripts/spa_tabs_smoke.py's `files` phase saves the files in Chrome after a page was used.
 */
import { readFileSync } from "node:fs";
import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ExportToolbarProps } from "../components/ExportToolbar";

const given = vi.hoisted(() => [] as unknown[]);
vi.mock("../components/ExportToolbar", () => ({ default: (p: unknown) => { given.push(p); return null; } }));
vi.mock("react-plotly.js", () => ({ default: () => null }));
vi.mock("html-to-image", () => ({ toPng: async () => "data:image/png;base64,AA==" }));

import CvExperimentPanel from "../components/CvExperimentPanel";
import DnssecChainPanel from "../components/DnssecChainPanel";
import IkeMessagesPanel from "../components/IkeMessagesPanel";
import ManyDemandsSection, { demandsRun, pairsRun } from "../components/ManyDemandsSection";
import QkdnRelaySection from "../components/QkdnRelaySection";
import SiteFigure from "../components/SiteFigure";
import SettingsPairsPanel from "../components/SettingsPairsPanel";
import TunnelEndPanel from "../components/TunnelEndPanel";
import VpnPacketPanel from "../components/VpnPacketPanel";
import { csvText, downloadGif, takeExportNotice } from "../lib/exporters";
import { oneRotationCsv, rotation } from "../lib/rotation/rotation";
import { bb84CsvRows, EMPTY_BB84_RUN, eveOfRound, takeRound } from "../lib/sim/bb84Run";
import { compareTables, PAGE_TABLES } from "../lib/sim/protocolLab/levelRouting";
import { levelsCsvRows } from "../lib/sim/protocolLab/levelRoutingView";
import { presetById } from "../lib/sim/protocolLab/publishedNetworks";
import { ProtocolLabSim, protocolLabCsvRows, type ProtocolLabState } from "../lib/sim/protocolLabSim";
import { PaperSim, paperCsvRows, type PaperFlowState } from "../lib/sim/paperSim";
import BB84 from "./BB84";
import CaLab from "./CaLab";
import CvQkdLab from "./CvQkdLab";
import Benchmarks from "./Benchmarks";
import KeyRotation from "./KeyRotation";
import Overview from "./Overview";
import PaperDataExchange from "./PaperDataExchange";
import { interopLine } from "./PQCValidator";
import ProtocolLab from "./ProtocolLab";
import QkdProtocols from "./QkdProtocols";
import QuantumSecureE2E from "./QuantumSecureE2E";
import TlsLab from "./TlsLab";
import Verification from "./Verification";

/** The toolbar's props a page drawn at `at` gives, by name; and the page's markup. */
function draw(page: ComponentType<any>, at = "/", props = {}) {
  given.length = 0;
  const html = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [at] }, createElement(page, props)));
  return { html, bars: Object.fromEntries((given as ExportToolbarProps[]).map((p) => [p.name, p])) };
}
const json = (p: ExportToolbarProps) => p.jsonProvider!() as Record<string, any>;
const columns = (rows: Record<string, any>[]) => csvText(rows).split("\n")[0].split(",");

describe("/bb84", () => {
  it("saves the Eve setting of each round, not the box's", () => {
    const off = { on: false, prob: 1 }, on = { on: true, prob: 0.4 };
    expect([off, off, on].map(eveOfRound)).toEqual([0, 0, 0.4]);
    const rows = bb84CsvRows({ qber: [0.01, null, 0.12], pool: [5, 5, 5], seeds: [7, 8, 9], eve: [0, 0, 0.4] }, 12);
    expect(rows.map((r) => [r.round, r.eve_intercept_probability])).toEqual([[10, 0], [11, 0], [12, 0.4]]);
    const update = { qber: 0.01, pool_size: 1, frames: [], engine: "Worker (CPU)", pulsesPerSec: 1 };
    const quiet = takeRound(EMPTY_BB84_RUN, update, 0.11, off);
    expect([quiet.withEve, takeRound(quiet, update, 0.11, on).withEve]).toEqual([0, 1]);
  });

  it("saves the channel, where it came from and that it is a simulation", () => {
    const j = json(draw(BB84, "/bb84").bars.bb84);
    expect(j.simulation).toMatch(/nothing is measured/);
    expect(j.channel).toMatchObject({ linkLengthKm: expect.any(Number), mu: expect.any(Number), Y0: expect.any(Number) });
    expect([j.channel_from, j.eve_history]).toEqual(["bundle", []]);
    expect(j).not.toHaveProperty("eve");
  });
});

it("one rotation is saved as its times and its moment, with no median and no percentile", () => {
  const rows = oneRotationCsv("ipsec", rotation("ipsec").steps, "2026-12-30T00:00:00.000Z");
  expect(columns(rows).filter((c) => /median|p05|p95/.test(c))).toEqual([]);
  expect(rows[0]).toMatchObject({ rotation_at: "2026-12-30T00:00:00.000Z", ms: rotation("ipsec").steps[0].ms });
});

it("/cv-qkd's experiment says its spectra are computed here, with the seed in each row", () => {
  const p = draw(CvExperimentPanel, "/", { narrow: false }).bars["cv-experiment"];
  expect(json(p).simulation).toMatch(/computed in the browser .* none of the authors' samples/);
  expect(json(p)).not.toHaveProperty("source");
  expect(p.csvProvider!()[0]).toMatchObject({ seed: 1, symbols: 16_000 });
});

it("/physics says in each file whether its parameters are the stack's or the bundle's", () => {
  // The form is drawn once a request was answered or failed, which a first drawing does not reach: the `files` phase reads the file.
  const page = readFileSync(new URL("PhysicsParams.tsx", import.meta.url), "utf8");
  expect(page.match(/parameters_from: PARAMETERS_FROM\[bundled \? "bundle" : "stack"\]/g)).toHaveLength(2);
  // Values the stack answered before stay the stack's when a later request fails.
  expect(page).toContain("if (!fields) { setFields(bundledEditableFields()); setBundled(true); }");
});

it("/pqc's log says why there is no check against liboqs", () => {
  expect(interopLine(null, "HTTP 429: slow down", null, true)).toContain("refused: HTTP 429: slow down");
  expect(interopLine(null, null, "timed out", true)).toContain("timed out");
  expect(interopLine(null, null, null, false)).toContain("needs the backend");
  expect(interopLine(null, null, null, true)).not.toContain("needs the backend");
});

describe("/protocol-lab", () => {
  it("saves each tab's own figure and numbers, under a name of its own", () => {
    expect(draw(ProtocolLab, "/protocol-lab").bars).toHaveProperty("protocol-lab");
    const { bars } = draw(ProtocolLab, "/protocol-lab?figure=levels");
    expect(bars["protocol-lab-levels"].pngTargetSelector).toBe("#protocol-lab-level-routing-svg");
    expect(bars).not.toHaveProperty("protocol-lab");
    const rows = levelsCsvRows(compareTables(presetById("tokyo-2010"), PAGE_TABLES));
    expect(rows.map((r) => [r.levels_each_link_reports, r.upside_down, r.decisions, r.routes_differ]))
      .toEqual([["three", false, 13_000, 3_680], ["supply", false, 13_000, 1_168], ["three", true, 13_000, 5_119]]);
  });

  it("names the unit of a store in its column", () => {
    const stores = (scenario: string | null) => {
      let s: ProtocolLabState | undefined;
      const sim = new ProtocolLabSim((x) => { s = x; }, { presetId: "secoqc-vienna-2008", paceMs: 100 });
      sim.loadPreset("secoqc-vienna-2008", scenario);
      sim.step();
      sim.dispose();
      return columns(protocolLabCsvRows(s!)).filter((c) => c.startsWith("buf_"));
    };
    for (const [scenario, unit] of [[null, "_keys"], ["secoqc-reroute-2008", "_bits"]] as const) {
      const names = stores(scenario);
      expect(names.length).toBeGreaterThan(0);
      expect(names.filter((c) => !c.endsWith(unit))).toEqual([]);
    }
  });

  it("saves the demands placed at the step shown, with the network and the rule", () => {
    const p = presetById("secoqc-vienna-2008");
    const demands = [{ from: "BRT", to: "FRM", bps: 2000, priority: 1 }, { from: "SIE", to: "ERD", bps: 1000, priority: 1 }];
    const { frames } = demandsRun(p, demands, "hops");
    expect(frames[0].csv.map((r) => typeof r.got_bps)).toEqual(["number", "string"]);
    expect(frames[1].csv.map((r) => typeof r.got_bps)).toEqual(["number", "number"]);
    expect(pairsRun(p, "hops").frames.map((f) => f.csv.length).slice(0, 3)).toEqual([1, 2, 3]);
    const bar = draw(ManyDemandsSection, "/", { narrow: false }).bars["protocol-lab-demands"];
    expect(bar.csvProvider!()[0]).toMatchObject({ network: "secoqc-vienna-2008", rule: "hops", step_shown: "3 of 3" });
  });

  it("says which step of the relayed key the values are of", () => {
    const rows: Record<string, any>[] = draw(QkdnRelaySection).bars["protocol-lab-layers"].csvProvider!();
    expect(rows.every((r) => /^(\d+) of \1$/.test(r.step_shown as string) && r.hex !== "not there yet")).toBe(true);
  });
});

it("a page that reads the stack says when it did and whether the last request failed", () => {
  expect(json(draw(Overview).bars.overview)).toMatchObject({ observed_at: null, request_failed: null });
  expect(json(draw(Benchmarks).bars["kme-rounds"])).toMatchObject({ observed_at: null, request_failed: null });
  expect(json(draw(Verification, "/verify").bars.verification)).toMatchObject({
    browser_cross_check: null, observed_at: { agility: null, keyrate: null, budgets: null }, requests_failed: {} });
});

it("/ca saves the checks of the token and of the Merkle tree certificates, as it says it does", () => {
  // The two sections report theirs once they have run, which a first drawing does not reach: the `files` phase reads them.
  expect(json(draw(CaLab, "/ca?tab=mtc").bars.ca)).toHaveProperty("merkle_tree_checks", null);
});

it("a file that depends on a choice names it in its rows", () => {
  expect(draw(VpnPacketPanel, "/", { narrow: false }).bars["vpn-packet"].csvProvider!()[0]).toMatchObject({ lane: "ipsec", listener_knows: "no key" });
  expect(draw(IkeMessagesPanel, "/", { narrow: false }).bars["ike-messages"].csvProvider!()[0]).toHaveProperty("listener_learns", "nothing");
  expect(draw(TlsLab, "/tls").bars.tls.csvProvider!()[0]).toMatchObject({ group: "X25519MLKEM768", broken: "" });
});

it("/paper-flow says that its packets and bytes are the paper's budgets, but for the one record it seals", () => {
  let s: PaperFlowState | undefined;
  const sim = new PaperSim((x) => { s = x; });
  for (let i = 0; i < 6; i++) sim.step();
  sim.dispose();
  const from = paperCsvRows(s!.history).map((r) => r.counted_from);
  expect(from.slice(0, 4).every((x) => /Table 1; not traffic/.test(x as string))).toBe(true);
  expect(from[4]).toBe("the record sealed in this page");
  expect(draw(PaperDataExchange, "/paper-flow").bars).toHaveProperty("paper-data-exchange");
});

it("/qkd-protocols says that it is a model, and whether its finite rates are there yet", () => {
  const p = draw(QkdProtocols, "/qkd-protocols").bars["qkd-protocols"];
  expect(json(p).model).toMatch(/nothing is measured/);
  expect(json(p).finite_key.still_being_computed).toBe(true);
  expect(p.csvProvider!()[0]).toHaveProperty("finite_rates", "still being computed");
});

it("/cv-qkd names its files by tab, and the run's length is the run's", () => {
  for (const tab of ["a", "b", "c", "d"]) expect(draw(CvQkdLab, `/cv-qkd?tab=${tab}`).bars).toHaveProperty(`cv-qkd-tab-${tab}`);
  const j = json(draw(CvQkdLab, "/cv-qkd").bars["cv-qkd-tab-a"]);
  expect(j).not.toHaveProperty("length_km");
  expect(j.run.length_km).toBe(j.two_link.length_ab_km);
});

it("/tls and /ca name a figure's file by the open tab", () => {
  expect(draw(TlsLab, "/tls?tab=psk").bars.tls.figureName).toBe("tls-psk");
  expect(draw(CaLab, "/ca?tab=token").bars.ca.figureName).toBe("ca-token");
});

describe("a recording whose figure is closed", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("saves nothing and says so", async () => {
    vi.stubGlobal("SVGSVGElement", class {});
    vi.stubGlobal("document", { createElement: () => { throw new Error("a file was made"); } });
    let looks = 0;
    const figure = { clientWidth: 10, clientHeight: 10, get isConnected() { return ++looks < 3; } } as unknown as HTMLElement;
    await downloadGif("x", figure, 2000, 20);
    expect(looks).toBe(3);
    expect(takeExportNotice()).toBe("nothing saved: the figure being recorded was closed");
  });
});

describe("a saved picture says what it is", () => {
  const SAYS = /simulation in your browser|not observed|none is computed here|computed here, not measured|no query is sent|not a capture|no key is computed here|medians of|nothing is measured here|not the running stack/i;
  const PICTURES: [string, ComponentType<any>, string, object][] = [
    ["qkdn-relay-svg", QkdnRelaySection, "/", {}],
    ["vpn-packet-svg", VpnPacketPanel, "/", { narrow: false }],
    ["tunnel-end-svg", TunnelEndPanel, "/", {}],
    ["settings-pairs-svg", SettingsPairsPanel, "/", {}],
    ["ike-messages-svg", IkeMessagesPanel, "/", { narrow: false }],
    ["dnssec-chain-svg", DnssecChainPanel, "/", {}],
    ["topology-svg", SiteFigure, "/", { id: "topology-svg", topo: { nodes: [], edges: [] }, lights: [], playing: false }],
    ["rotation-svg", KeyRotation, "/", {}],
    ["e2e-arch-svg", QuantumSecureE2E, "/e2e", {}],
    ["bb84-flow-svg", BB84, "/bb84", {}],
    ["paper-flow-topology-svg", PaperDataExchange, "/paper-flow", {}],
    ["cvqkd-two-link-svg", CvQkdLab, "/cv-qkd?tab=b", {}],
    ["cvqkd-two-way-svg", CvQkdLab, "/cv-qkd?tab=c", {}],
    ["cvqkd-two-way-optics-svg", CvQkdLab, "/cv-qkd?tab=c", {}],
    ["cv-flow-svg", CvQkdLab, "/cv-qkd?tab=d", {}],
    ["many-users-svg", QkdProtocols, "/qkd-protocols?view=cv", {}],
    ["eight-users-svg", QkdProtocols, "/qkd-protocols?view=cv", {}],
    ["cv-experiment-svg", CvQkdLab, "/cv-qkd?tab=d", {}],
  ];
  it.each(PICTURES)("%s", (id, page, at, props) => {
    const svg = new RegExp(`<svg id="${id}"[\\s\\S]*?</svg>`).exec(draw(page, at, props).html)?.[0] ?? "";
    expect([...svg.matchAll(/<text[^>]*>(.*?)<\/text>/g)].map((m) => m[1]).join(" ")).toMatch(SAYS);
  });
});
