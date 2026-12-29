import { useEffect, useRef } from "react";
import { colors } from "../lib/commonStyles";
import { latestIntersection } from "../lib/layout";
import { BROWSER_FRAMES, GatedLoop, motionSpanMs, type FigureMotion } from "../lib/runMotion";
import { CvQkdIcon, type CvQkdIconKind } from "./CvQkdArchitectureIcons";

/** The figure's id stem; each tab's figure adds its tab (`-a`, `-b`, `-c`), so no id is used twice on the page. */
export const QKDN_LAYERS_SVG_ID = "cvqkd-qkdn-layers-svg";
export const QKDN_LAYERS_TITLE = "The QKD network's layers, after ITU-T Y.3800 Fig. 3";
export const QKDN_LAYERS_MANAGERS = "Beside the layers, two managers: the user network's own, and the QKDN manager, which monitors and manages the QKDN as a whole (Y.3800).";
/** The wide layout's width without the managers' column. */
const LAYERS_W = 880;
export const QKDN_LAYERS_NAMES_NOTE = "Line names follow ITU-T Y.3802; nothing here claims conformance to it.";

/** A link's kind, drawn as ITU-T Y.3803 Fig. 4 draws them: keys solid, synchronisation and control dotted; the
 * quantum channel in the accent colour, application data thin. Which reference points carry keys is Q.4160 Table 1's. */
export type LinkKind = "quantum" | "key" | "sync" | "control" | "data";

export interface LayerBox { id: string; icon: CvQkdIconKind; x: number; y: number; w: number; h: number; lines: string[]; dim?: boolean }
export interface LayerLink {
  id: string; kind: LinkKind; x0: number; y0: number; x1: number; y1: number;
  /** "end" draws the arrowhead at (x1, y1), "start" at (x0, y0), "both" at both, "none" at neither. */
  arrow: "end" | "start" | "both" | "none";
  label: string; lx: number; ly: number; anchor: "start" | "middle" | "end";
}
/**
 * What drives a rail's particles. "generate", "fetch" and "consume" are the three rates: the symbols on the quantum
 * channel, and the keys up Kq-1 and Ak. The two on the QKD link's classical channel: "with-symbols" (Qsync, the phase
 * reference) goes out with the symbols, at their rate and speed; "messages" (Qdist) only while the step's protocol
 * uses it (QdistWindow).
 */
export type RailRate = "generate" | "fetch" | "consume" | "with-symbols" | "messages";
/** Where particles run, and what drives them. */
export interface Rail { x0: number; y0: number; x1: number; y1: number; rate: RailRate }
/** What a classical link of the quantum layer carries: the phase reference with the symbols, or the protocol's messages. */
export type ClassicalMoves = "with-symbols" | "messages";

/**
 * When Qdist carries the protocol's messages in a step, as shares of the step's motion span (lib/runMotion.ts,
 * motionSpanMs) counted from the step. Tabs A and B: from parameter estimation to the end of reconciliation, at the
 * shares the run figure lights those stages (lib/sim/cvqkdRunView.ts, LIGHTS_AT). Tab C: the whole of a classical stage.
 */
export interface QdistWindow { from: number; to: number }

/** What one tab puts in the layers. */
export interface LayersContent {
  tab: "a" | "b" | "c";
  /** Lines of the four boxes that differ by tab. */
  appsA: string; appsB: string; kmA: string; kmB: string;
  qkdA: string[]; qkdB: string[];
  /** The quantum layer's links between the two modules, top to bottom; a classical one says what its particles carry. */
  quantum: { id: string; kind: LinkKind; arrow: LayerLink["arrow"]; label: string; moves?: ClassicalMoves }[];
  /** True on tab C, which makes no key: its key management and service layers are drawn dimmed. */
  noKeys: boolean;
  /** Particles per second on each rail kind; 0 for none. */
  rates: { generate: number; fetch: number; consume: number };
  /** When Qdist carries messages in this step; null when it carries none in it, and the messages still on it go. */
  qdist: QdistWindow | null;
  /** What Qdist carries, in numbers the page computes elsewhere: the lines written under it. */
  qdistNote: string[];
  label: string;
}

/** Pixels a second: a symbol (and the phase reference beside it) and a key; a classical message, twice as fast. */
export const SYMBOL_SPEED = 70;
export const MESSAGE_SPEED = 140;
/** Messages a second on each of Qdist's directions while it carries them: enough to see, not a count of messages. */
export const MESSAGES_PER_SECOND = 12;

const CLASSICAL_RATES: ReadonlySet<RailRate> = new Set<RailRate>(["with-symbols", "messages"]);

/**
 * The figure's particles apart from their drawing: where each one is on its rail, which rails send one in a frame,
 * and how many frames moved a particle of the classical channel (Qsync or Qdist) and of Qdist alone. No DOM, so a
 * test can step it frame by frame.
 */
export class LayerParticles {
  readonly parts: { rail: number; s: number }[] = [];
  /** Frames in which a particle on Qsync or Qdist moved. */
  classicalFrames = 0;
  /** Frames in which a particle on Qdist moved. */
  qdistFrames = 0;
  private readonly owed: number[];
  private window: QdistWindow | null = null;
  /** Seconds of motion since the step. */
  private since = 0;
  private opened = false;

  constructor(readonly rails: readonly Rail[], private readonly rates: LayersContent["rates"]) {
    this.owed = rails.map(() => 0);
  }

  /** A step: its clock starts at 0, with its window; a step without one ends the messages still on Qdist. */
  step(window: QdistWindow | null): void {
    this.window = window;
    this.since = 0;
    this.opened = false;
    if (!window) {
      for (let i = this.parts.length - 1; i >= 0; i--) if (this.rails[this.parts[i].rail].rate === "messages") this.parts.splice(i, 1);
    }
  }

  /** Reset: no particle, and no step yet. */
  clear(): void {
    this.parts.length = 0;
    this.owed.fill(0);
    this.window = null;
    this.since = 0;
    this.opened = false;
  }

  /** Whether Qdist carries messages now, in a step whose motion takes `spanS` seconds. */
  carrying(spanS: number): boolean {
    const w = this.window;
    return w !== null && this.since >= w.from * spanS && this.since < w.to * spanS;
  }

  private perSecond(rate: RailRate, carrying: boolean): number {
    if (rate === "messages") return carrying ? MESSAGES_PER_SECOND : 0;
    return rate === "fetch" ? this.rates.fetch : rate === "consume" ? this.rates.consume : this.rates.generate;
  }

  /** One frame, `dt` seconds of motion after the last: 0 is a still frame, which sends and moves nothing. */
  advance(dt: number, spanS: number): void {
    if (dt <= 0) return;
    this.since += dt;
    const carrying = this.carrying(spanS);
    const opens = carrying && !this.opened;
    if (carrying) this.opened = true;
    this.rails.forEach((r, i) => {
      // The step's first message leaves as Qdist opens, so a step with a short window still carries one.
      if (opens && r.rate === "messages") this.owed[i] = Math.max(this.owed[i], 1);
      else this.owed[i] += this.perSecond(r.rate, carrying) * dt;
      while (this.owed[i] >= 1) { this.parts.push({ rail: i, s: 0 }); this.owed[i] -= 1; }
    });
    let classical = false, qdist = false;
    for (let i = this.parts.length - 1; i >= 0; i--) {
      const p = this.parts[i], r = this.rails[p.rail];
      p.s += ((r.rate === "messages" ? MESSAGE_SPEED : SYMBOL_SPEED) * dt) / Math.max(1, Math.hypot(r.x1 - r.x0, r.y1 - r.y0));
      if (CLASSICAL_RATES.has(r.rate)) classical = true;
      if (r.rate === "messages") qdist = true;
      if (p.s >= 1) this.parts.splice(i, 1);
    }
    if (classical) this.classicalFrames++;
    if (qdist) this.qdistFrames++;
  }
}

const BAND_NAMES = ["Service layer", "QKDN control layer", "Key management layer", "Quantum layer"] as const;

/** A line of text in the figure that is not a link's label; `id` "qdist" marks what Qdist carries. */
export interface LayerNote { x: number; y: number; text: string; anchor: "start" | "middle" | "end"; tone: "danger" | "mute" | "sec"; id?: string }

/** A manager beside the layers it manages, with where its double arrows to them run. */
export interface LayerManager { id: string; x: number; y: number; w: number; h: number; lines: string[]; arrows: { x0: number; x1: number; y0: number; y1: number }[] }

/** The figure's geometry: boxes, links and their labels, the bands, and the rails the particles run on. */
export function layersLayout(c: LayersContent, narrow: boolean): {
  W: number; H: number; boxes: LayerBox[]; links: LayerLink[]; bands: { y: number; h: number; text: string }[];
  notes: LayerNote[]; rails: Rail[];
  /** Where the security boundary's dashed line runs, between the service and QKDN control layers (wide only). */
  boundaryY: number | null;
  /** Fig. 3's two management layers, at the side (wide only). */
  managers: LayerManager[];
} {
  const qn = c.quantum.length;
  if (!narrow) {
    const W = LAYERS_W + 104;
    const L = { x: 132, w: 214 }, R = { x: 626, w: 238 };
    const gx0 = L.x + L.w + 6, gx1 = R.x - 6, mid = (gx0 + gx1) / 2;
    const svc = { y: 62, h: 56 }, ctl = { y: 152, h: 26 }, km = { y: 202, h: 56 };
    const qk = { y: 288, h: 30 + qn * 24 + (c.qdistNote.length > 0 ? 10 + (c.qdistNote.length - 1) * 14 : 0) };
    const H = qk.y + qk.h + 72;
    const box = (id: string, icon: CvQkdIconKind, at: { x: number; w: number }, band: { y: number; h: number }, lines: string[], dim?: boolean): LayerBox =>
      ({ id, icon, x: at.x, y: band.y, w: at.w, h: band.h, lines, dim });
    const boxes: LayerBox[] = [
      box("apps-a", "tunnel", L, svc, ["Alice's applications", c.appsA], c.noKeys),
      box("apps-b", "tunnel", R, svc, ["Bob's applications", c.appsB], c.noKeys),
      box("km-a", "key", L, km, ["Key manager (KMA, KSA)", c.kmA], c.noKeys),
      box("km-b", "key", R, km, ["Key manager (KMA, KSA)", c.kmB], c.noKeys),
      box("qkd-a", c.tab === "c" ? "beamSplitter" : "laser", L, qk, c.qkdA),
      box("qkd-b", c.tab === "c" ? "laser" : "detector", R, qk, c.qkdB),
    ];
    const cxA = L.x + 40, cxB = R.x + 40;
    const links: LayerLink[] = [
      { id: "Ax", kind: "data", x0: gx0, y0: svc.y + 36, x1: gx1, y1: svc.y + 36, arrow: "both",
        label: "Ax: application data (IPsec, TLS)", lx: mid, ly: svc.y + 26, anchor: "middle" },
      { id: "Kx-1", kind: "key", x0: gx0, y0: km.y + 36, x1: gx1, y1: km.y + 36, arrow: "both",
        label: "Kx-1: KM link (key relay and sync)", lx: mid, ly: km.y + 26, anchor: "middle" },
      { id: "Ak-a", kind: "key", x0: cxA, y0: km.y - 2, x1: cxA, y1: svc.y + svc.h + 2, arrow: "end",
        label: "Ak", lx: cxA + 7, ly: svc.y + svc.h + 18, anchor: "start" },
      { id: "Ak-b", kind: "key", x0: cxB, y0: km.y - 2, x1: cxB, y1: svc.y + svc.h + 2, arrow: "end",
        label: "Ak", lx: cxB + 7, ly: svc.y + svc.h + 18, anchor: "start" },
      { id: "Kq-1-a", kind: "key", x0: cxA, y0: qk.y - 2, x1: cxA, y1: km.y + km.h + 2, arrow: "end",
        label: "Kq-1", lx: cxA + 7, ly: km.y + km.h + 17, anchor: "start" },
      { id: "Kq-1-b", kind: "key", x0: cxB, y0: qk.y - 2, x1: cxB, y1: km.y + km.h + 2, arrow: "end",
        label: "Kq-1", lx: cxB + 7, ly: km.y + km.h + 17, anchor: "start" },
      { id: "Ck", kind: "control", x0: mid - 120, y0: ctl.y + ctl.h, x1: mid - 120, y1: km.y + 36, arrow: "none",
        label: "Ck", lx: mid - 114, ly: ctl.y + ctl.h + 13, anchor: "start" },
      { id: "Cq", kind: "control", x0: mid + 120, y0: ctl.y + ctl.h, x1: mid + 120, y1: qk.y + 4, arrow: "none",
        label: "Cq", lx: mid + 126, ly: km.y + km.h + 17, anchor: "start" },
    ];
    c.quantum.forEach((q, i) => {
      const y = qk.y + 24 + i * 24;
      links.push({ id: q.id, kind: q.kind, x0: gx0, y0: y, x1: gx1, y1: y, arrow: q.arrow, label: q.label, lx: mid, ly: y - 6, anchor: "middle" });
    });
    // On tab A the quantum signal also runs up the key path as keys; on tab C there is no key to carry.
    const rails: Rail[] = [];
    const q0 = links.find((l) => l.kind === "quantum");
    if (q0 && c.rates.generate > 0) {
      for (const l of links.filter((x) => x.kind === "quantum")) {
        const fwd = l.arrow !== "start";
        rails.push({ x0: fwd ? l.x0 : l.x1, y0: l.y0, x1: fwd ? l.x1 : l.x0, y1: l.y1, rate: "generate" });
      }
    }
    // The classical channel's links, each way its arrow points: Qsync with the symbols, Qdist the protocol's messages.
    for (const q of c.quantum) {
      const l = links.find((x) => x.id === q.id);
      if (!l || !q.moves || (q.moves === "with-symbols" && c.rates.generate <= 0)) continue;
      if (l.arrow !== "start") rails.push({ x0: l.x0, y0: l.y0, x1: l.x1, y1: l.y1, rate: q.moves });
      if (l.arrow === "start" || l.arrow === "both") rails.push({ x0: l.x1, y0: l.y1, x1: l.x0, y1: l.y0, rate: q.moves });
    }
    if (c.rates.fetch > 0) rails.push({ x0: cxB, y0: qk.y - 4, x1: cxB, y1: km.y + km.h + 4, rate: "fetch" });
    if (c.rates.consume > 0) rails.push({ x0: cxB, y0: km.y - 4, x1: cxB, y1: svc.y + svc.h + 4, rate: "consume" });
    const bands = [svc, ctl, km, qk].map((b, i) => ({ y: b.y, h: b.h, text: BAND_NAMES[i] }));
    const qdistLink = links.find((l) => l.id === "Qdist");
    const notes: LayerNote[] = [
      { x: mid, y: svc.y + svc.h + 19, text: "security boundary: keys leave at Ak (Y.3803 section 7.4)", anchor: "middle" as const, tone: "danger" as const },
      { x: mid, y: ctl.y + 17, text: "the controller never handles a key (ITU-T Y.3804 section 8)", anchor: "middle" as const, tone: "sec" as const },
      { x: 12, y: H - 44, text: QKDN_LAYERS_MANAGERS, anchor: "start" as const, tone: "mute" as const },
      { x: 12, y: H - 30, text: "Below this figure, the physical layer: the fibre and what shares it. The QKD link's channels need not share", anchor: "start" as const, tone: "mute" as const },
      { x: 12, y: H - 14, text: "one physical link (ITU-T Y.3800 Appendix II). " + QKDN_LAYERS_NAMES_NOTE, anchor: "start" as const, tone: "mute" as const },
      // What Qdist carries, under its line and between the two modules.
      ...(qdistLink ? c.qdistNote.map((text, k) => ({ x: mid, y: qdistLink.y0 + 15 + k * 14, text, anchor: "middle" as const, tone: "sec" as const, id: "qdist" })) : []),
    ];
    const mx = LAYERS_W + 22, across = (y: number) => ({ x0: LAYERS_W - 4, x1: mx - 2, y0: y, y1: y });
    const managers: LayerManager[] = [
      { id: "user-manager", x: mx, y: svc.y, w: 76, h: svc.h, lines: ["Network", "manager"], arrows: [across(svc.y + svc.h / 2)] },
      { id: "qkdn-manager", x: mx, y: ctl.y - 6, w: 76, h: qk.y + qk.h + 6 - (ctl.y - 6), lines: ["QKDN", "manager"],
        arrows: [...[ctl, km, qk].map((b) => across(b.y + b.h / 2)), { x0: mx + 38, x1: mx + 38, y0: svc.y + svc.h + 2, y1: ctl.y - 8 }] },
    ];
    return { W, H, boxes, links, bands, notes, rails, boundaryY: svc.y + svc.h + 7, managers };
  }
  // Narrow: in each band Alice's box above Bob's, full width, and the band's links listed under them with a sample
  // of each line's style; on the quantum layer the symbols run down the gap between the two modules.
  const W = 360, x = 12, w = W - 24;
  const lists = [["Ax: application data (IPsec, TLS)"], ["the controller never handles a key (Y.3804 8)", "Ck and Cq: control only (dotted)"],
    ["Kx-1: KM link (key relay and sync)", "Ak up, Kq-1 down: keys only (solid)"], c.quantum.map((q) => q.label)];
  const kinds: LinkKind[][] = [["data"], ["control", "control"], ["key", "key"], c.quantum.map((q) => q.kind)];
  const contents: [LayerBox["icon"], string[], LayerBox["icon"], string[], boolean][] = [
    ["tunnel", ["Alice's applications", c.appsA], "tunnel", ["Bob's applications", c.appsB], c.noKeys],
    ["node", ["QKDN controller", "routes and controls the links; no keys"], "node", [], false],
    ["key", ["Key manager: Alice", c.kmA], "key", ["Key manager: Bob", c.kmB], c.noKeys],
    [c.tab === "c" ? "beamSplitter" : "laser", c.qkdA, c.tab === "c" ? "laser" : "detector", c.qkdB, false],
  ];
  const boxes: LayerBox[] = [], links: LayerLink[] = [], bands: { y: number; h: number; text: string }[] = [];
  const notes: LayerNote[] = [];
  const rails: Rail[] = [];
  let y = 52;
  contents.forEach(([iA, lA, iB, lB, dim], bi) => {
    const hA = 14 + lA.length * 16, hB = bi === 1 ? 0 : 14 + lB.length * 16, gap = bi === 3 ? 30 : bi === 1 ? 0 : 10;
    const yA = y + 22, yB = yA + hA + gap, yL = yB + hB + 18;
    const extra = bi === 3 ? c.qdistNote.length : 0;
    const h = (yL - y) + (lists[bi].length + extra) * 17 + 4;
    bands.push({ y, h, text: BAND_NAMES[bi] });
    boxes.push({ id: `n${bi}a`, icon: iA, x, y: yA, w, h: hA, lines: lA, dim });
    // One controller, centralised or not (ITU-T Y.3800 section 8.2.3): drawn once.
    if (bi !== 1) boxes.push({ id: `n${bi}b`, icon: iB, x, y: yB, w, h: hB, lines: lB, dim });
    lists[bi].forEach((t, k) => {
      const ly = yL + k * 17;
      links.push({ id: `${bi}-${k}`, kind: kinds[bi][k] ?? "data", x0: x, y0: ly - 4, x1: x + 22, y1: ly - 4, arrow: "none",
                   label: t, lx: x + 28, ly, anchor: "start" });
    });
    if (bi === 3 && c.rates.generate > 0) rails.push({ x0: W / 2, y0: yA + hA + 4, x1: W / 2, y1: yB - 4, rate: "generate" });
    if (bi === 3) {
      // Alice's module above Bob's: Alice to Bob runs down the gap, Bob to Alice up it, Qsync left of the symbols and
      // Qdist right of them.
      const down = (x0: number, rate: RailRate): Rail => ({ x0, y0: yA + hA + 4, x1: x0, y1: yB - 4, rate });
      const up = (x0: number, rate: RailRate): Rail => ({ x0, y0: yB - 4, x1: x0, y1: yA + hA + 4, rate });
      for (const q of c.quantum) {
        if (!q.moves || (q.moves === "with-symbols" && c.rates.generate <= 0)) continue;
        const x0 = W / 2 + (q.moves === "with-symbols" ? -36 : 36);
        if (q.arrow === "both") rails.push(up(x0 - 6, q.moves), down(x0 + 6, q.moves));
        else rails.push(q.arrow === "start" ? up(x0, q.moves) : down(x0, q.moves));
      }
      c.qdistNote.forEach((text, k) => notes.push({ x: x + 28, y: yL + (lists[bi].length + k) * 17, text, anchor: "start", tone: "sec", id: "qdist" }));
    }
    y += h + 6;
  });
  notes.push({ x: 12, y: y + 12, text: "The physical layer is drawn below this figure.", anchor: "start", tone: "mute" });
  notes.push({ x: 12, y: y + 28, text: "Not drawn on a narrow screen: Fig. 3's two managers,", anchor: "start", tone: "mute" });
  notes.push({ x: 12, y: y + 44, text: "the user network's own and the QKDN manager, which", anchor: "start", tone: "mute" });
  notes.push({ x: 12, y: y + 60, text: "manages the QKDN as a whole.", anchor: "start", tone: "mute" });
  notes.push({ x: 12, y: y + 76, text: "Line names follow ITU-T Y.3802;", anchor: "start", tone: "mute" });
  notes.push({ x: 12, y: y + 92, text: "nothing here claims conformance to it.", anchor: "start", tone: "mute" });
  return { W, H: y + 104, boxes, links, bands, notes, rails, boundaryY: null, managers: [] };
}

const STROKE: Record<LinkKind, { w: number; dash?: string; col: string }> = {
  quantum: { w: 2.4, col: colors.accent },
  key: { w: 2, col: colors.success },
  sync: { w: 1.6, dash: "5 4", col: colors.textSec },
  control: { w: 1.4, dash: "2 4", col: colors.textMute },
  data: { w: 1.2, col: colors.borderLt },
};

/**
 * One tab's QKD network, by the layers of ITU-T Y.3800 Fig. 3: the service layer (the applications and the
 * application link Ax), the QKDN control layer (a controller that never handles a key, joined by Ck and Cq), the key
 * management layer (a key manager at each node, the KM link Kx-1, keys handed up at Ak across the security boundary),
 * and the quantum layer (the QKD modules and the QKD link's channels: Qqc, the quantum channel; Qsync and Qdist, the
 * classical channel's synchronisation and distillation). The physical layer, the fibre and what shares it, is
 * components/FibreLayerSvg.tsx, drawn under this figure. Beside the layers stand Fig. 3's two managers. Boxes, words and lines are SVG; the moving symbols, keys and
 * classical messages are drawn on a Canvas laid over it, hidden from assistive technology, and move only while the
 * page's run runs, or for one step's time after a Step (`motion`, lib/runMotion.ts's GatedLoop): Pause holds them
 * where they are, Reset clears them, and off screen or with "reduce motion" asked for nothing moves. On the classical
 * channel, Qsync's phase reference goes out with the symbols, and Qdist carries messages only in the part of each step
 * that uses it (`content.qdist`, LayerParticles), with what it carries written under it. The frames drawn are counted
 * in data-particle-frames, those that moved a particle of the classical channel in data-classical-frames, and those
 * that moved one on Qdist in data-qdist-frames.
 */
export default function QkdnLayersFigure({ content, block, motion, periodMs, narrow }: {
  content: LayersContent;
  /** The tab's steps so far (blocks, or stages on tab C): a change is a new step, and 0 is before the first. */
  block: number;
  /** Whether it may move: the page's one status (lib/runMotion.ts). */
  motion: FigureMotion;
  /** The run's speed: how long a step's motion plays after a Step (ms). */
  periodMs: number;
  narrow: boolean;
}) {
  const v = layersLayout(content, narrow);
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const wrap = useRef<HTMLDivElement | null>(null);
  const lastBlock = useRef(block);
  const loop = useRef<GatedLoop | null>(null);
  const field = useRef<LayerParticles | null>(null);
  const live = useRef({ motion, periodMs });
  const { generate, fetch, consume } = content.rates;
  // The rails by value: the layout is computed anew on every render, and its loop should not be.
  const railsKey = JSON.stringify(v.rails);

  useEffect(() => {
    const c = canvas.current, w = wrap.current;
    const rails: Rail[] = JSON.parse(railsKey);
    if (!c || !w || rails.length === 0) return;
    const dpr = window.devicePixelRatio || 1;
    c.width = Math.round(v.W * dpr); c.height = Math.round(v.H * dpr);
    const ctx = c.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const f = new LayerParticles(rails, { generate, fetch, consume });
    field.current = f;
    const fill: Record<RailRate, string> = {
      generate: colors.accent, fetch: colors.success, consume: colors.success, "with-symbols": colors.textPri, messages: colors.warn,
    };
    // dt is 0 on a still frame: what is drawn stays where it is.
    const draw = (dt: number) => {
      ctx.clearRect(0, 0, v.W, v.H);
      f.advance(dt, motionSpanMs(live.current.periodMs) / 1000);
      for (const p of f.parts) {
        const rl = rails[p.rail];
        ctx.beginPath();
        ctx.arc(rl.x0 + (rl.x1 - rl.x0) * p.s, rl.y0 + (rl.y1 - rl.y0) * p.s, rl.rate === "with-symbols" ? 2.2 : 2.6, 0, Math.PI * 2);
        ctx.fillStyle = fill[rl.rate];
        ctx.fill();
      }
    };
    const l = new GatedLoop(BROWSER_FRAMES, draw, (frames, moving) => {
      if (moving && frames % 10 !== 0) return;
      w.setAttribute("data-particle-frames", String(frames));
      w.setAttribute("data-classical-frames", String(f.classicalFrames));
      w.setAttribute("data-qdist-frames", String(f.qdistFrames));
    });
    loop.current = l;
    l.setMotion(live.current.motion, live.current.periodMs);
    const io = typeof IntersectionObserver === "function" ? new IntersectionObserver((e) => l.setVisible(latestIntersection(e))) : null;
    io?.observe(w);
    return () => { l.dispose(); loop.current = null; field.current = null; io?.disconnect(); ctx.clearRect(0, 0, v.W, v.H); };
  }, [v.W, v.H, railsKey, generate, fetch, consume]);

  useEffect(() => {
    live.current = { motion, periodMs };
    const stepped = block !== lastBlock.current;
    lastBlock.current = block;
    const l = loop.current, f = field.current;
    if (!l || !f) return;
    // Reset: the particles go, and the cleared Canvas is drawn once. A step starts Qdist's window over.
    if (stepped && block === 0) { f.clear(); l.still(); }
    else if (stepped) f.step(content.qdist);
    l.setMotion(motion, periodMs, stepped && block > 0);
    // content.qdist goes with the step: it is read when `block` changes, the render that brings the step.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [motion, periodMs, block]);

  const font = narrow ? 12 : 12, small = narrow ? 11 : 11;
  const markerId = `${QKDN_LAYERS_SVG_ID}-${content.tab}-arrow`;
  return (
    <div ref={wrap} style={{ position: "relative", width: "100%", maxWidth: v.W }} data-qkdn-layers data-tab={content.tab}
         data-particle-frames="0" data-classical-frames="0" data-qdist-frames="0" data-motion={motion}>
      <svg id={`${QKDN_LAYERS_SVG_ID}-${content.tab}`} viewBox={`0 0 ${v.W} ${v.H}`} width="100%" role="img" aria-label={content.label}
           data-layout={narrow ? "narrow" : "wide"} data-layers={v.bands.length}
           style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}>
        <defs>
          {(["quantum", "key", "sync", "control", "data"] as const).map((k) => (
            <marker key={k} id={`${markerId}-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M0,0 L10,5 L0,10 z" fill={STROKE[k].col} />
            </marker>
          ))}
        </defs>
        <text x={12} y={18} fontSize={small} fontWeight={600} fill={colors.warn}>A simulation in your browser, not a measurement</text>
        <text x={12} y={36} fontSize={narrow ? 13 : 13} fontWeight={700} fill={colors.textPri}>{QKDN_LAYERS_TITLE}</text>
        {v.bands.map((b, i) => (
          <g key={b.text} data-band={b.text}>
            <rect x={narrow ? 6 : 126} y={b.y - (narrow ? 0 : 6)} width={narrow ? v.W - 12 : LAYERS_W - 132} height={b.h + (narrow ? -4 : 12)} rx={6}
                  fill="none" stroke={colors.border} strokeDasharray={i === 1 ? "3 3" : undefined} opacity={0.7} />
            {narrow ? (
              <text x={12} y={b.y + 15} fontSize={small} fontWeight={600} fill={colors.textSec}>{b.text}</text>
            ) : (
              // Two lines in the wide layout's narrow left column: "Key management" / "layer", and so on.
              <text x={12} y={b.y + b.h / 2 - 3} fontSize={small} fontWeight={600} fill={colors.textSec}>
                <tspan x={12}>{b.text.replace(/ layer$/, "")}</tspan>
                <tspan x={12} dy={14}>layer</tspan>
              </text>
            )}
          </g>
        ))}
        {v.boxes.map((b) => (
          <g key={b.id} data-box={b.id} opacity={b.dim ? 0.45 : 1}>
            <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={6} fill={colors.panelBg} stroke={b.dim ? colors.border : colors.accent} />
            <CvQkdIcon kind={b.icon} x={b.x + 8} y={b.y + 8} size={14} />
            {b.lines.map((t, k) => (
              <text key={k} x={b.x + 28} y={b.y + 19 + k * 16} fontSize={k === 0 ? font : small} fontWeight={k === 0 ? 600 : 400}
                    fill={k === 0 ? colors.textPri : colors.textSec}>{t}</text>
            ))}
          </g>
        ))}
        {v.managers.map((m) => (
          <g key={m.id} data-manager={m.id}>
            <rect x={m.x} y={m.y} width={m.w} height={m.h} rx={6} fill={colors.panelBg} stroke={colors.textSec} />
            {m.lines.map((t, k) => (
              <text key={k} x={m.x + m.w / 2} y={m.y + m.h / 2 - 2 + k * 15} fontSize={font} fontWeight={600} textAnchor="middle" fill={colors.textPri}>{t}</text>
            ))}
            {m.arrows.map((a, k) => (
              <line key={k} data-arrow x1={a.x0} y1={a.y0} x2={a.x1} y2={a.y1} stroke={STROKE.sync.col} strokeWidth={1.4}
                    markerEnd={`url(#${markerId}-sync)`} markerStart={`url(#${markerId}-sync)`} />
            ))}
          </g>
        ))}
        {v.links.map((l) => {
          const st = STROKE[l.kind];
          const m = `url(#${markerId}-${l.kind})`;
          return (
            <g key={l.id} data-link={l.id} data-kind={l.kind}>
              <line data-arrow x1={l.x0} y1={l.y0} x2={l.x1} y2={l.y1} stroke={st.col} strokeWidth={st.w} strokeDasharray={st.dash}
                    markerEnd={l.arrow === "end" || l.arrow === "both" ? m : undefined}
                    markerStart={l.arrow === "start" || l.arrow === "both" ? m : undefined} />
              <text x={l.lx} y={l.ly} textAnchor={l.anchor} fontSize={small} fill={colors.textSec}>{l.label}</text>
            </g>
          );
        })}
        {v.boundaryY !== null && (
          <line data-boundary x1={126} y1={v.boundaryY} x2={LAYERS_W - 6} y2={v.boundaryY} stroke={colors.danger} strokeWidth={1.2}
                strokeDasharray="6 4" opacity={0.8} />
        )}
        {v.notes.map((n, k) => (
          <text key={k} data-note={n.id} x={n.x} y={n.y} textAnchor={n.anchor} fontSize={small}
                fill={n.tone === "danger" ? colors.danger : n.tone === "mute" ? colors.textMute : colors.textSec}>{n.text}</text>
        ))}
      </svg>
      <canvas ref={canvas} aria-hidden="true" data-qkdn-particles
              style={{ position: "absolute", inset: 0, width: "100%", height: "100%", pointerEvents: "none" }} />
    </div>
  );
}
