import { useEffect, useRef } from "react";
import { colors } from "../lib/commonStyles";
import { latestIntersection } from "../lib/layout";
import { BROWSER_FRAMES, GatedLoop, type FigureMotion } from "../lib/runMotion";
import { CvQkdIcon, type CvQkdIconKind } from "./CvQkdArchitectureIcons";

/** The figure's id stem; each tab's figure adds its tab (`-a`, `-b`, `-c`), so no id is used twice on the page. */
export const QKDN_LAYERS_SVG_ID = "cvqkd-qkdn-layers-svg";
export const QKDN_LAYERS_TITLE = "The QKD network's layers, after ITU-T Y.3800 Fig. 3";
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
/** Where particles run, and which of the three rates drives them. */
export interface Rail { x0: number; y0: number; x1: number; y1: number; rate: "generate" | "fetch" | "consume" }

/** What one tab puts in the layers. */
export interface LayersContent {
  tab: "a" | "b" | "c";
  /** Lines of the four boxes that differ by tab. */
  appsA: string; appsB: string; kmA: string; kmB: string;
  qkdA: string[]; qkdB: string[];
  /** The quantum layer's links between the two modules, top to bottom. */
  quantum: { id: string; kind: LinkKind; arrow: LayerLink["arrow"]; label: string }[];
  /** True on tab C, which makes no key: its key management and service layers are drawn dimmed. */
  noKeys: boolean;
  /** Particles per second on each rail kind; 0 for none. */
  rates: { generate: number; fetch: number; consume: number };
  label: string;
}

const BAND_NAMES = ["Service layer", "Key management layer", "QKDN control layer", "Quantum layer"] as const;

/** The figure's geometry: boxes, links and their labels, the bands, and the rails the particles run on. */
export function layersLayout(c: LayersContent, narrow: boolean): {
  W: number; H: number; boxes: LayerBox[]; links: LayerLink[]; bands: { y: number; h: number; text: string }[];
  notes: { x: number; y: number; text: string; anchor: "start" | "middle" | "end"; tone: "danger" | "mute" | "sec" }[]; rails: Rail[];
  /** Where the security boundary's dashed line runs, between the service and key management layers (wide only). */
  boundaryY: number | null;
} {
  const qn = c.quantum.length;
  if (!narrow) {
    const W = 880;
    const L = { x: 132, w: 214 }, R = { x: 626, w: 238 };
    const gx0 = L.x + L.w + 6, gx1 = R.x - 6, mid = (gx0 + gx1) / 2;
    const svc = { y: 62, h: 56 }, km = { y: 152, h: 56 }, ctl = { y: 222, h: 26 }, qk = { y: 262, h: 30 + qn * 24 };
    const H = qk.y + qk.h + 58;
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
        label: "Kq-1", lx: cxA + 7, ly: km.y + km.h + 12, anchor: "start" },
      { id: "Kq-1-b", kind: "key", x0: cxB, y0: qk.y - 2, x1: cxB, y1: km.y + km.h + 2, arrow: "end",
        label: "Kq-1", lx: cxB + 7, ly: km.y + km.h + 12, anchor: "start" },
      { id: "Ck", kind: "control", x0: mid - 120, y0: ctl.y, x1: mid - 120, y1: km.y + 44, arrow: "none",
        label: "Ck", lx: mid - 114, ly: km.y + km.h - 1, anchor: "start" },
      { id: "Cq", kind: "control", x0: mid + 120, y0: ctl.y + ctl.h, x1: mid + 120, y1: qk.y + 4, arrow: "none",
        label: "Cq", lx: mid + 126, ly: qk.y - 1, anchor: "start" },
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
    if (c.rates.fetch > 0) rails.push({ x0: cxB, y0: qk.y - 4, x1: cxB, y1: km.y + km.h + 4, rate: "fetch" });
    if (c.rates.consume > 0) rails.push({ x0: cxB, y0: km.y - 4, x1: cxB, y1: svc.y + svc.h + 4, rate: "consume" });
    const bands = [svc, km, ctl, qk].map((b, i) => ({ y: b.y, h: b.h, text: BAND_NAMES[i] }));
    const notes = [
      { x: mid, y: svc.y + svc.h + 19, text: "security boundary: keys leave at Ak (Y.3803 section 7.4)", anchor: "middle" as const, tone: "danger" as const },
      { x: mid, y: ctl.y + 17, text: "the controller never handles a key (ITU-T Y.3804 section 8)", anchor: "middle" as const, tone: "sec" as const },
      { x: 12, y: H - 30, text: "Below this figure, the physical layer: the fibre and what shares it. The QKD link's channels need not share", anchor: "start" as const, tone: "mute" as const },
      { x: 12, y: H - 14, text: "one physical link (ITU-T Y.3800 Appendix II). " + QKDN_LAYERS_NAMES_NOTE, anchor: "start" as const, tone: "mute" as const },
    ];
    return { W, H, boxes, links, bands, notes, rails, boundaryY: svc.y + svc.h + 7 };
  }
  // Narrow: in each band Alice's box above Bob's, full width, and the band's links listed under them with a sample
  // of each line's style; on the quantum layer the symbols run down the gap between the two modules.
  const W = 360, x = 12, w = W - 24;
  const lists = [["Ax: application data (IPsec, TLS)"], ["Kx-1: KM link (key relay and sync)", "Ak up, Kq-1 down: keys only (solid)"],
    ["the controller never handles a key (Y.3804 8)", "Ck and Cq: control only (dotted)"], c.quantum.map((q) => q.label)];
  const kinds: LinkKind[][] = [["data"], ["key", "key"], ["control", "control"], c.quantum.map((q) => q.kind)];
  const contents: [LayerBox["icon"], string[], LayerBox["icon"], string[], boolean][] = [
    ["tunnel", ["Alice's applications", c.appsA], "tunnel", ["Bob's applications", c.appsB], c.noKeys],
    ["key", ["Key manager: Alice", c.kmA], "key", ["Key manager: Bob", c.kmB], c.noKeys],
    ["node", ["QKDN controller", "routes and controls the links; no keys"], "node", [], false],
    [c.tab === "c" ? "beamSplitter" : "laser", c.qkdA, c.tab === "c" ? "laser" : "detector", c.qkdB, false],
  ];
  const boxes: LayerBox[] = [], links: LayerLink[] = [], bands: { y: number; h: number; text: string }[] = [];
  const notes: { x: number; y: number; text: string; anchor: "start" | "middle" | "end"; tone: "danger" | "mute" | "sec" }[] = [];
  const rails: Rail[] = [];
  let y = 52;
  contents.forEach(([iA, lA, iB, lB, dim], bi) => {
    const hA = 14 + lA.length * 16, hB = bi === 2 ? 0 : 14 + lB.length * 16, gap = bi === 3 ? 30 : bi === 2 ? 0 : 10;
    const yA = y + 22, yB = yA + hA + gap, yL = yB + hB + 18;
    const h = (yL - y) + lists[bi].length * 17 + 4;
    bands.push({ y, h, text: BAND_NAMES[bi] });
    boxes.push({ id: `n${bi}a`, icon: iA, x, y: yA, w, h: hA, lines: lA, dim });
    // One controller, centralised or not (ITU-T Y.3800 section 8.2.3): drawn once.
    if (bi !== 2) boxes.push({ id: `n${bi}b`, icon: iB, x, y: yB, w, h: hB, lines: lB, dim });
    lists[bi].forEach((t, k) => {
      const ly = yL + k * 17;
      links.push({ id: `${bi}-${k}`, kind: kinds[bi][k] ?? "data", x0: x, y0: ly - 4, x1: x + 22, y1: ly - 4, arrow: "none",
                   label: t, lx: x + 28, ly, anchor: "start" });
    });
    if (bi === 3 && c.rates.generate > 0) rails.push({ x0: W / 2, y0: yA + hA + 4, x1: W / 2, y1: yB - 4, rate: "generate" });
    y += h + 6;
  });
  notes.push({ x: 12, y: y + 12, text: "The physical layer is drawn below this figure.", anchor: "start", tone: "mute" });
  notes.push({ x: 12, y: y + 28, text: "Line names follow ITU-T Y.3802;", anchor: "start", tone: "mute" });
  notes.push({ x: 12, y: y + 44, text: "nothing here claims conformance to it.", anchor: "start", tone: "mute" });
  return { W, H: y + 56, boxes, links, bands, notes, rails, boundaryY: null };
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
 * application link Ax), the key management layer (a key manager at each node, the KM link Kx-1, keys handed up at Ak
 * across the security boundary), the QKDN control layer (a controller that never handles a key, joined by Ck and Cq),
 * and the quantum layer (the QKD modules and the QKD link's channels: Qqc, the quantum channel; Qsync and Qdist, the
 * classical channel's synchronisation and distillation). The physical layer, the fibre and what shares it, is
 * components/FibreLayerSvg.tsx, drawn under this figure. Boxes, words and lines are SVG; the moving symbols and keys
 * are drawn on a Canvas laid over it, hidden from assistive technology, and move only while the page's run runs, or
 * for one step's time after a Step (`motion`, lib/runMotion.ts's GatedLoop): Pause holds them where they are, Reset
 * clears them, and off screen or with "reduce motion" asked for nothing moves. The frames drawn are counted in
 * data-particle-frames.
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
  const parts = useRef<{ rail: number; s: number }[]>([]);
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
    parts.current = [];
    const owed = rails.map(() => 0);
    const perSecond = rails.map((r) => (r.rate === "generate" ? generate : r.rate === "fetch" ? fetch : consume));
    const speed = 70;
    // dt is 0 on a still frame: what is drawn stays where it is.
    const draw = (dt: number) => {
      const ps = parts.current;
      ctx.clearRect(0, 0, v.W, v.H);
      if (dt > 0) rails.forEach((_, r) => {
        owed[r] += perSecond[r] * dt;
        while (owed[r] >= 1) { ps.push({ rail: r, s: 0 }); owed[r] -= 1; }
      });
      for (let i = ps.length - 1; i >= 0; i--) {
        const p = ps[i], rl = rails[p.rail];
        p.s += (speed * dt) / Math.max(1, Math.hypot(rl.x1 - rl.x0, rl.y1 - rl.y0));
        if (p.s >= 1) { ps.splice(i, 1); continue; }
        ctx.beginPath();
        ctx.arc(rl.x0 + (rl.x1 - rl.x0) * p.s, rl.y0 + (rl.y1 - rl.y0) * p.s, 2.6, 0, Math.PI * 2);
        ctx.fillStyle = rl.rate === "generate" ? colors.accent : colors.success;
        ctx.fill();
      }
    };
    const l = new GatedLoop(BROWSER_FRAMES, draw, (frames, moving) => {
      if (!moving || frames % 10 === 0) w.setAttribute("data-particle-frames", String(frames));
    });
    loop.current = l;
    l.setMotion(live.current.motion, live.current.periodMs);
    const io = typeof IntersectionObserver === "function" ? new IntersectionObserver((e) => l.setVisible(latestIntersection(e))) : null;
    io?.observe(w);
    return () => { l.dispose(); loop.current = null; io?.disconnect(); ctx.clearRect(0, 0, v.W, v.H); };
  }, [v.W, v.H, railsKey, generate, fetch, consume]);

  useEffect(() => {
    live.current = { motion, periodMs };
    const stepped = block !== lastBlock.current;
    lastBlock.current = block;
    const l = loop.current;
    if (!l) return;
    // Reset: the particles go, and the cleared Canvas is drawn once.
    if (stepped && block === 0) { parts.current.length = 0; l.still(); }
    l.setMotion(motion, periodMs, stepped && block > 0);
  }, [motion, periodMs, block]);

  const font = narrow ? 12 : 12, small = narrow ? 11 : 11;
  const markerId = `${QKDN_LAYERS_SVG_ID}-${content.tab}-arrow`;
  return (
    <div ref={wrap} style={{ position: "relative", width: "100%", maxWidth: v.W }} data-qkdn-layers data-tab={content.tab}
         data-particle-frames="0" data-motion={motion}>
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
            <rect x={narrow ? 6 : 126} y={b.y - (narrow ? 0 : 6)} width={narrow ? v.W - 12 : v.W - 132} height={b.h + (narrow ? -4 : 12)} rx={6}
                  fill="none" stroke={colors.border} strokeDasharray={i === 2 ? "3 3" : undefined} opacity={0.7} />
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
          <line data-boundary x1={126} y1={v.boundaryY} x2={v.W - 6} y2={v.boundaryY} stroke={colors.danger} strokeWidth={1.2}
                strokeDasharray="6 4" opacity={0.8} />
        )}
        {v.notes.map((n, k) => (
          <text key={k} x={n.x} y={n.y} textAnchor={n.anchor} fontSize={small}
                fill={n.tone === "danger" ? colors.danger : n.tone === "mute" ? colors.textMute : colors.textSec}>{n.text}</text>
        ))}
      </svg>
      <canvas ref={canvas} aria-hidden="true" data-qkdn-particles
              style={{ position: "absolute", inset: 0, width: "100%", height: "100%", pointerEvents: "none" }} />
    </div>
  );
}
