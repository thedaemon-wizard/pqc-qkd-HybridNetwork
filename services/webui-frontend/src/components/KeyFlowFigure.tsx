import { useEffect, useRef } from "react";
import { colors } from "../lib/commonStyles";
import { latestIntersection } from "../lib/layout";
import { keyFlow, type NetworkSettings } from "../lib/sim/classicalKeyAssignment";
import { SECONDS_PER_BLOCK, keyFlowAt, particleRates } from "../lib/sim/keyFlowClock";
import { CvQkdIcon, type CvQkdIconKind } from "./CvQkdArchitectureIcons";

/** The figure's id. */
export const KEY_FLOW_SVG_ID = "cvqkd-key-flow-svg";

const fmt = (v: number) => Math.round(v).toLocaleString("en-US");

interface Box { id: string; icon: CvQkdIconKind; x: number; y: number; w: number; h: number; lines: string[]; fill?: number }
interface Rail { id: "generate" | "fetch" | "consume"; x0: number; y0: number; x1: number; y1: number }

/** The text alternative: the time and the three stores, in words. */
export function keyFlowLabel(s: NetworkSettings, block: number): string {
  const at = keyFlowAt(s, block * SECONDS_PER_BLOCK);
  const minutes = Math.round(at.seconds / 60);
  const state = at.full ? "full" : keyFlow(s).bufferFills ? "filling" : "empty";
  return `SD-KMS's key flow after Makris et al., at ${minutes} minutes of a one-hour run: the QKD provider's buffer holds `
    + `${fmt(at.buffer)} of ${fmt(s.bufferKeys)} keys (${state}), the KMS agents hold ${fmt(at.store)} keys, and the `
    + `encryptors have taken ${fmt(at.consumed)}`;
}

function layout(s: NetworkSettings, block: number, narrow: boolean): { W: number; H: number; boxes: Box[]; rails: Rail[]; layers: { y: number; text: string }[] } {
  const at = keyFlowAt(s, block * SECONDS_PER_BLOCK);
  const share = s.activeShare >= 0.999 ? "all the time" : `${Math.round(s.activeShare * 100)} % of the time`;
  const items: Omit<Box, "x" | "y" | "w" | "h">[] = [
    { id: "link", icon: "fibre", lines: [`QKD link: ${fmt(s.skrBitsPerSecond)} bit/s`, `while active, ${share}`] },
    { id: "buffer", icon: "rack", lines: ["QKD provider's buffer", `${fmt(at.buffer)} of ${fmt(s.bufferKeys)} keys${at.full ? ", full" : ""}`],
      fill: s.bufferKeys > 0 ? at.buffer / s.bufferKeys : 0 },
    { id: "agents", icon: "node", lines: [`KMS agents fetch ${s.agentFetchPerSecond} key/s`, `holding ${fmt(at.store)} keys`] },
    { id: "encryptors", icon: "tunnel", lines: [`IPsec encryptors, ${s.nodes} nodes`, `${s.encryptorPerMinPerNode} key/min each; ${fmt(at.consumed)} taken`] },
  ];
  if (narrow) {
    const W = 360, x = 12, w = 336, h = 58, gap = 34, top = 44;
    const boxes = items.map((it, i) => ({ ...it, x, y: top + i * (h + gap), w, h }));
    const rail = (i: number, id: Rail["id"]): Rail => ({ id, x0: x + w / 2, y0: boxes[i].y + h + 4, x1: x + w / 2, y1: boxes[i + 1].y - 4 });
    return { W, H: top + 4 * h + 3 * gap + 16, boxes, rails: [rail(0, "generate"), rail(1, "fetch"), rail(2, "consume")], layers: [] };
  }
  const W = 880, h = 60, top = 40, rowGap = 50, labelW = 150;
  const left = { x: 20 + labelW, w: 250 }, right = { x: 520, w: 350 };
  const row = (r: number) => top + r * (h + rowGap);
  const boxes: Box[] = [
    { ...items[0], x: left.x, y: row(0), w: left.w, h },
    { ...items[1], x: right.x, y: row(0), w: right.w, h },
    { ...items[2], x: right.x, y: row(1), w: right.w, h },
    { ...items[3], x: right.x, y: row(2), w: right.w, h },
  ];
  const cx = right.x + right.w / 2;
  const rails: Rail[] = [
    { id: "generate", x0: left.x + left.w + 4, y0: row(0) + h / 2, x1: right.x - 4, y1: row(0) + h / 2 },
    { id: "fetch", x0: cx, y0: row(0) + h + 4, x1: cx, y1: row(1) - 4 },
    { id: "consume", x0: cx, y0: row(1) + h + 4, x1: cx, y1: row(2) - 4 },
  ];
  return {
    W, H: row(2) + h + 16, boxes, rails,
    layers: [{ y: row(0) + h / 2 + 4, text: "QKD layer" }, { y: row(1) + h / 2 + 4, text: "KMS layer" }, { y: row(2) + h / 2 + 4, text: "Application layer" }],
  };
}

/**
 * Tab A's key flow as the SD-KMS testbed's Fig. 1 draws its network side (N. Makris et al., arXiv:2611.15374v1): a
 * QKD layer (the link and each user's QKD provider buffer), a KMS layer (the agents that fetch from it) and an
 * application layer (the IPsec encryptors). The boxes, words and arrows are SVG, so they are read aloud, found by
 * search and measured by the page's gates; the moving keys are drawn on a Canvas laid over it, hidden from assistive
 * technology, at a density that follows the logarithm of each stream's keys per second. Each block of the run above
 * advances the figure's clock by six minutes of the SD-KMS run (an hour is ten blocks). With "reduce motion" asked
 * for, or the figure off screen, nothing moves.
 */
export default function KeyFlowFigure({ settings, block, running, reducedMotion, narrow }: {
  settings: NetworkSettings; block: number; running: boolean; reducedMotion: boolean; narrow: boolean;
}) {
  const v = layout(settings, block, narrow);
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const wrap = useRef<HTMLDivElement | null>(null);
  const rates = particleRates(settings);
  const label = keyFlowLabel(settings, block);
  const minutes = Math.round((block * SECONDS_PER_BLOCK) / 60);
  const lastBlock = useRef(block);
  const activeUntil = useRef(0);

  // A Step (a new block) animates for a few seconds; a Run animates throughout.
  useEffect(() => {
    if (lastBlock.current !== block) { lastBlock.current = block; activeUntil.current = performance.now() + 2500; }
  }, [block]);

  useEffect(() => {
    const c = canvas.current, w = wrap.current;
    if (!c || !w || reducedMotion) return;
    const dpr = window.devicePixelRatio || 1;
    c.width = Math.round(v.W * dpr); c.height = Math.round(v.H * dpr);
    const ctx = c.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    let visible = true;
    // Off screen nothing moves; coming into view after a block replays that block's flow for a moment.
    const io = typeof IntersectionObserver === "function" ? new IntersectionObserver((e) => {
      const now = latestIntersection(e);
      if (now && !visible && lastBlock.current > 0) activeUntil.current = performance.now() + 2500;
      visible = now;
    }) : null;
    io?.observe(w);
    const parts: { rail: number; s: number }[] = [];
    const owed = [0, 0, 0];
    const perSecond = [rates.generate, rates.fetch, rates.consume];
    let frames = 0, raf = 0, last = performance.now();
    const speed = 60; // px per second along a rail
    const tick = (now: number) => {
      const dt = Math.min(0.1, (now - last) / 1000); last = now;
      const on = visible && (running || now < activeUntil.current);
      ctx.clearRect(0, 0, v.W, v.H);
      if (on) {
        for (let r = 0; r < 3; r++) {
          owed[r] += perSecond[r] * dt;
          while (owed[r] >= 1) { parts.push({ rail: r, s: 0 }); owed[r] -= 1; }
        }
      }
      for (let i = parts.length - 1; i >= 0; i--) {
        const p = parts[i], rl = v.rails[p.rail];
        const len = Math.hypot(rl.x1 - rl.x0, rl.y1 - rl.y0);
        p.s += (speed * dt) / len;
        if (p.s >= 1) { parts.splice(i, 1); continue; }
        ctx.beginPath();
        ctx.arc(rl.x0 + (rl.x1 - rl.x0) * p.s, rl.y0 + (rl.y1 - rl.y0) * p.s, 2.6, 0, Math.PI * 2);
        ctx.fillStyle = colors.accent;
        ctx.fill();
      }
      if (parts.length > 0) { frames++; if (frames % 10 === 0) w.setAttribute("data-particle-frames", String(frames)); }
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => { cancelAnimationFrame(raf); io?.disconnect(); ctx.clearRect(0, 0, v.W, v.H); };
  }, [v.W, v.H, narrow, reducedMotion, running, rates.generate, rates.fetch, rates.consume]);

  const font = narrow ? 13 : 12, line = narrow ? 17 : 16;
  return (
    <div ref={wrap} style={{ position: "relative", width: "100%", maxWidth: v.W }} data-key-flow-figure data-minutes={minutes}
         data-particle-frames="0">
      <svg id={KEY_FLOW_SVG_ID} viewBox={`0 0 ${v.W} ${v.H}`} width="100%" role="img" aria-label={label}
           style={{ display: "block" }} data-layout={narrow ? "narrow" : "wide"}>
        <defs>
          <marker id="cvqkd-key-flow-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M0,0 L10,5 L0,10 z" fill={colors.accent} />
          </marker>
        </defs>
        <text x={narrow ? 12 : 10} y={22} fontSize={narrow ? 14 : 13} fontWeight={700} fill={colors.textPri}>
          {`SD-KMS's key flow (Makris et al., Fig. 1), ${minutes} min of a one-hour run`}
        </text>
        {v.layers.map((l) => (
          <text key={l.text} x={20} y={l.y} fontSize={12} fill={colors.textMute}>{l.text}</text>
        ))}
        {v.boxes.map((b) => (
          <g key={b.id} data-box={b.id}>
            <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={6} fill={colors.panelDark} stroke={colors.border} strokeWidth={1} />
            {b.fill !== undefined && (
              <rect data-fill={b.id} x={b.x + 1} y={b.y + b.h - 6} width={Math.max(0, (b.w - 2) * Math.min(1, b.fill))} height={5}
                    fill={colors.accent} opacity={0.75} />
            )}
            <CvQkdIcon kind={b.icon} x={b.x + 8} y={b.y + 10} size={narrow ? 16 : 20} lit={block > 0} />
            {b.lines.map((t, k) => (
              <text key={k} x={b.x + (narrow ? 30 : 34)} y={b.y + 24 + k * line} fontSize={font}
                    fill={k === 0 ? colors.textPri : colors.textSec}>{t}</text>
            ))}
          </g>
        ))}
        {v.rails.map((r) => (
          <line key={r.id} data-arrow={r.id} x1={r.x0} y1={r.y0} x2={r.x1} y2={r.y1} stroke={colors.border} strokeWidth={1.5}
                markerEnd="url(#cvqkd-key-flow-arrow)" />
        ))}
      </svg>
      <canvas ref={canvas} aria-hidden="true" data-key-flow-particles
              style={{ position: "absolute", left: 0, top: 0, width: "100%", height: "100%", pointerEvents: "none" }} />
    </div>
  );
}
