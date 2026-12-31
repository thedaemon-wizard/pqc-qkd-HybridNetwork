/**
 * The architecture figures of /paper-flow and /e2e beside the published ones they are drawn after: the same parts, links
 * and marks, no more and no fewer, the same arrowheads, links that touch the parts they join, and the parts in the same order. Until 2026-12-29 /paper-flow called its figure faithful to the paper's
 * while a trusted node had one QKD device instead of two and the PQC handshake went past the tunnels.
 */
import { FieldFigure } from "../../components/FieldExperimentsPanel";
import { ManyUsersFigure } from "../../components/ManyUsersPanel";
import { TwinFieldFigure } from "../../components/TwinFieldPanel";
import { readFileSync } from "node:fs";
import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import E2eArchSvg from "../../components/E2eArchSvg";
import Gg02RoundSvg from "../../components/Gg02RoundSvg";
import MultiHopTopologySvg from "../../components/MultiHopTopologySvg";
import QkdRoundSvg from "../../components/QkdRoundSvg";
import { QkdnRelayFigure } from "../../components/QkdnRelaySection";
import TwoWayOpticsSvg from "../../components/TwoWayOpticsSvg";
import { MAX_HOP_COUNT, PHASE_OF_LAYER } from "../sim/paperSim";
import { likeness, partsAway } from "./likeness";
import { twoWaySummary, TWO_WAY_DEFAULTS } from "../sim/cvqkdTwoWay";
import { twoWayStages } from "../sim/cvqkdTwoWayStages";
import { PAGE_DEFAULTS } from "../sim/cvqkdWdm";
import CvExperimentSvg from "../../components/CvExperimentSvg";
import { experimentSteps, runExperiment } from "../sim/cvExperiment";
import { EightUsersFigure } from "../../components/EightUsersReplay";
import { EIGHT_USERS_FIGURE, EIGHT_USERS_STEPS } from "./eightUsersFigure";
import { CvFlowSvg } from "../../components/CvFlowPanel";
import FlowFigureSvg from "../../components/FlowFigureSvg";
import { BB84_FLOW, CV_FLOW, SITE_FLOW, hilFlow } from "./flowFigures";
import { cvFlowSteps } from "../sim/cvExperimentFlow";
import SiteFigure from "../../components/SiteFigure";
import { UsersFigure } from "../../components/UsersOutsidePanel";
import HIL from "../../pages/HIL";
import { DATA_LINKS, USERS_FIGURES, usersSteps } from "./usersFigures";
import { FIELD_FIGURES, FIELD_STEPS, type Field } from "./fieldFigures";
import { MANY_USERS_FIGURE, manyUsersSteps } from "./manyUsersFigure";
import { TWIN_FIGURE, twinSteps } from "./twinFieldFigure";
import CvQkdOpticsSvg from "../../components/CvQkdOpticsSvg";
import { ARNIKA_FIG3, ETSI014_FIG1, ETSI014_FIG2, FUNG_FIG1, JAIN_FIG1, JAIN_FIG2, LISBON_FIG3, QPON_FIG1A, QPON_FIG4, TORONTO_FIG1, LAU_FIG51A, LAU_FIG51B, LO_FIG1, MA_FIG1, SINGAPORE_FIG1, SPOOREN_FIG3, SUN_FIG1, XU_FIG5A, Y3800_FIG3, Y79_FIG4, Y79_FIG5, Y79_FIG6 } from "./sourceFigures";

const draw = (figure: ReactElement) => renderToStaticMarkup(createElement(MemoryRouter, null, figure));
const chain = (hopCount: number, currentPhase = 0) => draw(createElement(MultiHopTopologySvg, { hopCount, currentPhase }));
const e2e = draw(createElement(E2eArchSvg, { mode: "C", step: 0, moving: false, failedLayer: null, fatal: false }));
const stages = twoWayStages(TWO_WAY_DEFAULTS, PAGE_DEFAULTS);
const optics = (stage: number | null) => draw(createElement(TwoWayOpticsSvg, {
  params: TWO_WAY_DEFAULTS, transmittance: twoWaySummary(TWO_WAY_DEFAULTS).T, stage: stage === null ? null : stages[stage], motion: "still",
}));
const relay = (lights: readonly string[]) => draw(createElement(QkdnRelayFigure, { lights, playing: false }));
const optic = (protocol: "bb84" | "bbm92" | "mdi") => draw(createElement(QkdRoundSvg, { protocol, round: null, partIndex: null, photonRefs: [], compact: false }));
const gg02 = (detection: "homodyne" | "heterodyne") => draw(createElement(Gg02RoundSvg, { detection, round: null, partIndex: null, pulsesRef: null, compact: false }));
const tabA = (detection: "homodyne" | "heterodyne") => draw(createElement(CvQkdOpticsSvg, { link: { detection, vA: 4, transmittance: 0.4, eta: 0.6, vEl: 0.01, xi: 0.01 }, lengthKm: 20, ran: false, motion: "still", narrow: false }));
const run = runExperiment(1000, 1), experiment = (lights: readonly string[]) => draw(createElement(CvExperimentSvg, { run, lights, playing: false }));
const bb84Flow = draw(createElement(FlowFigureSvg, { id: "f", figure: BB84_FLOW, lights: [], playing: false, lines: {}, caption: "", label: "" })), cvFlow = (lights: readonly string[]) => draw(createElement(CvFlowSvg, { lights, playing: false }));
const users = (reach: "ends" | "middle" | "forwarded") => draw(createElement(UsersFigure, { reach, inner: false, open: [false, false, false], events: { mlkem: false, relay: false, gateway: false }, lights: [], playing: false }));
const twin = (step: number | null, bits: readonly [number, number] = [0, 0]) => draw(createElement(TwinFieldFigure, { bits, step, playing: false }));
const field = (f: Field, lights: readonly string[] = []) => draw(createElement(FieldFigure, { field: f, lights, playing: false }));
const all = (svg: string, name: string) => [...svg.matchAll(new RegExp(`${name}="([^"]*)"`, "g"))].map((m) => m[1]);

const CASES = [["/paper-flow with one trusted node", chain(1), SPOOREN_FIG3], ["/e2e", e2e, ARNIKA_FIG3],
    ["/cv-qkd, two ways", optics(null), SUN_FIG1], ["/protocol-lab, the layers", relay([]), Y3800_FIG3],
    ["/qkd-protocols, BB84", optic("bb84"), XU_FIG5A], ["/qkd-protocols, BBM92", optic("bbm92"), MA_FIG1], ["/qkd-protocols, MDI-QKD", optic("mdi"), LO_FIG1],
    ["/qkd-protocols, GG02, homodyne", gg02("homodyne"), LAU_FIG51A], ["/qkd-protocols, GG02, heterodyne", gg02("heterodyne"), LAU_FIG51B], ["/cv-qkd, tab A, homodyne", tabA("homodyne"), LAU_FIG51A], ["/cv-qkd, tab A, heterodyne", tabA("heterodyne"), LAU_FIG51B], ["/cv-qkd, a published experiment", experiment([]), JAIN_FIG2],
    ["/cv-qkd, from its symbols to a key", cvFlow([]), JAIN_FIG1], ["/bb84, from clicks to key", bb84Flow, FUNG_FIG1],
    ["/, tab Topology", draw(createElement(SiteFigure, { id: "t", topo: { nodes: [], edges: [] }, lights: [], playing: false })), ETSI014_FIG2],
    ["/hil, the wiring", draw(createElement(HIL)), ETSI014_FIG1], ["/e2e, a key to both users", users("ends"), Y79_FIG4], ["/e2e, a key to the gateways", users("middle"), Y79_FIG5],
    ["/e2e, a key passed on", users("forwarded"), Y79_FIG6], ["/qkd-protocols, entangled photons beside traffic", field("shared"), SINGAPORE_FIG1], ["/qkd-protocols, BB84 on a campus", field("campus"), LISBON_FIG3],
    ["/qkd-protocols, twin-field", twin(null), TORONTO_FIG1], ["/qkd-protocols, one sender and many users", draw(createElement(ManyUsersFigure, { lights: [], playing: false })), QPON_FIG1A], ["/qkd-protocols, the experiment with eight users", draw(createElement(EightUsersFigure, { lights: [], playing: false })), QPON_FIG4]] as const;

describe("a figure is like the published one it is drawn after", () => {
  it.each(CASES)("%s", (_, svg, source) => {
    const l = likeness(svg, source);
    expect(l.missing, source.source).toEqual([]);
    expect([l.parts, l.links, l.marks]).toEqual([1, 1, 1]);
    expect(l.order).toBeGreaterThan(0.98);
  });

  it("the parts are as near to their places as docs/figures.md says of each drawing", () => {
    const table = CASES.map(([what, svg, source]) => {
      // The figure of BB84 has its decoder under its encoder, and the page has the two on one line: the decoder is measured by itself.
      const decoder = source === XU_FIG5A, { away } = likeness(svg, decoder ? { ...source, parts: source.parts.filter((p) => p[1] === "Bob") } : source);
      expect(away.largest, what).toBeLessThan(12);
      return `| ${what}${decoder ? ", the decoder" : ""} | ${away.median.toFixed(1)} % | ${away.largest.toFixed(1)} %, ${away.part} |`;
    });
    const doc = readFileSync(new URL("../../../../../docs/figures.md", import.meta.url).pathname, "utf8");
    expect(doc.split("\n").filter((l) => /^\| \/[^|]* \| [\d.]+ % \| [\d.]+ %, /.test(l))).toEqual(table);
  });
  it("a drawing with one part moved is found out at that part, whatever its size and shape", () => {
    const at = [[0, 0], [100, 0], [100, 50], [0, 50], [50, 25]], both = (moved: number, w = 1, h = 1) => at.map(([x, y], i) => ({ name: `p${i}`, from: { x, y }, to: { x: 7 + w * (x + (i === 4 ? moved : 0)), y: 3 + h * y } }));
    expect(partsAway(both(0, 3, 0.4)).largest).toBeCloseTo(0, 9);
    const off = partsAway(both(20, 2, 5));
    // 20 of 100 moved: the best fit goes along a little.
    expect([off.part, Math.round(off.largest * 10) / 10]).toEqual(["p4", 15.5]);
  });
  it("a box that stands in a frame stands in it whole", () => {
    const out = [CV_FLOW, SITE_FLOW, hilFlow(true), TWIN_FIGURE, EIGHT_USERS_FIGURE, ...Object.values(FIELD_FIGURES)].flatMap((f) => f.parts.flatMap((p) => f.frames
      .filter((r) => p.x > r.x && p.x < r.x + r.w && p.y > r.y && p.y < r.y + r.h)
      .filter((r) => p.x - p.w / 2 < r.x || p.x + p.w / 2 > r.x + r.w || p.y - p.h / 2 < r.y || p.y + p.h / 2 > r.y + r.h)
      .map((r) => `${p.node}: ${p.name} sticks out of ${r.label}`)));
    expect(out).toEqual([]);
  });
  it("the published experiment: every step lights links, every link is lit once, and the light goes from the transmitter to the receiver", () => {
    const lit = experimentSteps(run).map((s) => [...experiment(s.lights).matchAll(/<g data-link="([^"]*)" data-lit="true">/g)].map((m) => m[1].replace("&gt;", ">")));
    expect(lit.map((l) => l.length)).toEqual([8, 1, 9, 2, 6, 4, 1]);
    expect(lit.flat().sort()).toEqual(Object.entries(JAIN_FIG2.links).flatMap(([name, [n]]) => Array(n).fill(name)).sort());
  });

  it("from symbols to a key: every link and every mark is lit in one step, and what each step lights is in the figure", () => {
    const lights = cvFlowSteps().map((s) => s.lights), names = CV_FLOW.links.map((l) => l.name);
    expect(lights.flat().filter((l) => names.includes(l)).sort()).toEqual([...new Set(names)].sort());
    const known = new Set([...names, ...CV_FLOW.parts.map((p) => `${p.node}:${p.name}`), ...CV_FLOW.loops.map((l) => `${l.node}:${l.name}`), "Eve", "Alice:s_A", "Bob:s_B"]);
    expect(lights.flat().filter((l) => !known.has(l))).toEqual([]);
    for (const l of CV_FLOW.loops) expect(lights.flat()).toContain(`${l.node}:${l.name}`);
    // Both sides have a computer and a laser: a step of one lights none of the other's.
    const lit = (k: number) => [...cvFlow(lights[k]).matchAll(/data-part="[^"]*" data-node="([^"]*)"[^>]* data-lit="true"/g)].map((m) => m[1]);
    expect([new Set(lit(0)), new Set(lit(2))]).toEqual([new Set(["Alice"]), new Set(["Bob"])]);
    expect(cvFlow(lights[4])).toMatch(/data-link="correctness check" data-lit="true"/);
  });

  it("the field experiments: every link is lit in one step, and what a step lights is in the figure", () => {
    for (const f of ["shared", "campus"] as const) expect(FIELD_STEPS[f].flatMap((s) => s.lights).sort(), f).toEqual([...new Set(FIELD_FIGURES[f].links.map((l) => l.name))].sort());
    expect(field("shared", ["WDM>WDM"])).toMatch(/one entangled pair/);
    expect(field("shared", ["Ethernet"])).not.toMatch(/one entangled pair/);
  });

  it("the experiment with eight users: every link is lit in one step", () => {
    expect(EIGHT_USERS_STEPS.flatMap((s) => s.lights).sort()).toEqual([...new Set(EIGHT_USERS_FIGURE.links.map((l) => l.name))].sort());
  });

  it("one sender and many users: every link is lit in one step, whoever is trusted", () => {
    for (const trust of [true, false]) expect(manyUsersSteps(trust).flatMap((s) => s.lights).sort()).toEqual([...new Set(MANY_USERS_FIGURE.links.map((l) => l.name))].sort());
  });

  it("twin-field: the light goes into the loop both ways, comes back both ways, and leaves by the detector of the two bits", () => {
    const names = TWIN_FIGURE.links.map((l) => l.name), lit = (k: number, bits?: readonly [number, number]) => [...twin(k, bits).matchAll(/data-link="([^"]*)" data-lit="true"/g)].map((m) => m[1].replace("&gt;", ">"));
    for (const same of [true, false]) for (const s of twinSteps(same)) {
      for (const l of s.lights.filter((x) => x.includes(">"))) expect(names, l).toContain(l);
      for (const l of s.against) expect(s.lights, l).toContain(l);
    }
    expect(new Set([0, 1, 2, 4, 5].flatMap((k) => [...lit(k), ...lit(k, [0, 1])]))).toEqual(new Set(names));
    expect([lit(5, [1, 1]), lit(5, [0, 1])]).toEqual([["C>BS", "C>D0"], ["BS>D1"]]);
    // On the way back Bob's half goes from his fibre to the splitter: against the way the link is drawn, which starts at the splitter.
    const start = (k: number) => /data-link="BS&gt;Att, Bob side"[^>]*>.*?d="M\s*([\d.]+)/.exec(twin(k))?.[1];
    expect([start(1), start(4)]).toEqual(["416", "485"]);
    expect(twin(3, [0, 1])).toMatch(/phase 0.*phase π|phase π.*phase 0/s);
    expect(twin(2, [0, 1])).not.toMatch(/phase/);
  });

  it("users outside the network: a step lights links of its figure, all but the network's are lit once, and each stretch of the way has its links", () => {
    for (const reach of ["ends", "middle", "forwarded"] as const) {
      const links = USERS_FIGURES[reach].links, own = [...new Set(links.filter((l) => !l.name.startsWith("QKD link")).map((l) => l.name))];
      for (const key of [false, true]) expect(usersSteps(reach, key).flatMap((s) => s.lights).sort(), reach).toEqual(own.sort());
      for (const names of DATA_LINKS[reach]) for (const n of names) expect(links.map((l) => l.name)).toContain(n);
    }
  });
  it("and the measure notices what is left out, added, turned round or stands elsewhere", () => {
    const cut = chain(1).replace('data-part="Arnika" data-node="Trusted Node 1"', 'data-part="none" data-node="Trusted Node 1"');
    expect(likeness(cut, SPOOREN_FIG3)).toMatchObject({ parts: 21 / 22 });
    expect(likeness(cut, SPOOREN_FIG3).missing.slice(0, 2)).toEqual(["part Arnika in Trusted Node 1", "not in the source: part none in Trusted Node 1"]);
    const mirrored = chain(1).replace(/data-at="([\d.]+),/g, (_, x) => `data-at="${2000 - Number(x)},`);
    expect(likeness(mirrored, SPOOREN_FIG3).order).toBeLessThan(0.7);
    expect(likeness(chain(1).replace(/data-link="PQC Rosenpass&gt;PQC Rosenpass"/, ""), SPOOREN_FIG3).links).toBeLessThan(1);
    // One arrowhead less, a link that ends elsewhere, and a second lock.
    const spoiled = (from: string | RegExp, to: string) => { const s = relay([]).replace(from, to); expect(s).not.toBe(relay([])); return likeness(s, Y3800_FIG3); };
    expect(spoiled(/(data-link="KM link A-B".*?data-heads=")both/, "$1end").missing[0]).toBe("link KM link A-B: heads end, not both, or its ends are elsewhere");
    expect(spoiled(/(data-link="KM link A-B".*?d="M)([\d.]+) /, "$1330 ").links).toBeLessThan(1);
    expect(spoiled("</svg>", '<g data-mark="K_1"></g></svg>').missing).toEqual(["mark K_1: 3, not 2"]);
    // A link without an arrowhead that runs the wrong way, since the dot that plays it would.
    expect(likeness(users("middle"), { ...Y79_FIG5, links: { ...Y79_FIG5.links, "IKE responder>IKE initiator": [1, "none", "IKE initiator", "IKE responder"] } }).links).toBeLessThan(1);
  });
});

describe("the chain of trusted nodes", () => {
  it("draws up to two trusted nodes, or the first and how many more there are", () => {
    for (let n = 1; n <= MAX_HOP_COUNT; n++) {
      const svg = chain(n), frames = all(svg, "data-frame");
      expect(frames).toEqual(["End Node Alice", ...(n === 2 ? [1, 2] : [1]).map((i) => `Trusted Node ${i}`), "End Node Bob"]);
      expect(Number(all(svg, "data-rest")[0] ?? 0) + frames.length - 2, `${n} trusted nodes`).toBe(n);
    }
  });

  it("gives each hop a key of its own, the same at both of its ends", () => {
    for (const n of [1, 2, 5]) {
      const groups = [...chain(n).matchAll(/<g data-key-of-hop="(\d+)">(.*?stroke="(#[0-9a-f]{6})")/g)].map((m) => [m[1], m[3]]);
      const colour = new Map(groups.map(([hop, c]) => [hop, c]));
      for (const [hop, c] of groups) expect(colour.get(hop), `hop ${hop}`).toBe(c);
      expect(new Set(colour.values()).size, `${n} trusted nodes`).toBe(colour.size);
      expect(colour.size).toBe(n === 1 ? 2 : 3);
    }
  });

  it("lights in each phase what paperSim runs in it", () => {
    const lit = (phase: number) => {
      const tags = chain(1, phase).match(/<g [^>]*data-lit="true"[^>]*>/g) ?? [];
      return [...new Set(tags.map((t) => /data-(?:part|link)="([^"]*)"/.exec(t)![1].replace("&gt;", ">")))].sort();
    };
    expect(lit(PHASE_OF_LAYER.qkd)).toEqual(["QKD Device", "QKD Device>QKD Device"]);
    expect(lit(PHASE_OF_LAYER.arnika)).toEqual(["Arnika", "Arnika>Arnika", "KMS Keystore", "KMS Keystore>Arnika"]);
    expect(lit(PHASE_OF_LAYER.wireguard)).toEqual(["Arnika>VPN WireGuard", "VPN WireGuard", "VPN WireGuard>VPN WireGuard"]);
    expect(lit(PHASE_OF_LAYER.rosenpass)).toEqual(["PQC Rosenpass", "PQC Rosenpass>Final VPN WireGuard", "PQC Rosenpass>PQC Rosenpass"]);
    expect(lit(PHASE_OF_LAYER.data)).toEqual(["DATA", "DATA>DATA", "Final VPN WireGuard", "Final VPN WireGuard>Final VPN WireGuard"]);
    expect(lit(0)).toEqual([]);
  });
});

describe("the two-way optical layout", () => {
  it("lights the light's way in the order of the protocol, and nothing in the classical stages", () => {
    const lit = (i: number) => (optics(i).match(/<g data-link="[^"]*" data-lit="true"/g) ?? []).map((t) => /data-link="([^"]*)"/.exec(t)![1].replace("&gt;", ">"));
    expect(stages.map((_, i) => lit(i))).toEqual([
      ["laser B>mode B"], ["mode B>mirror 1", "mirror 1>splitter A"], ["laser A>mode A", "mode A>splitter A"], ["splitter A>detector A"],
      ["splitter A>mirror 2", "mirror 2>splitter B"], ["splitter B>detector B1", "splitter B>detector B2"], [], [],
    ]);
  });
});
