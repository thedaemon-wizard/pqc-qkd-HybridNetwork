/**
 * /paper-flow's figure, after Fig. 3 of Spooren et al., arXiv:2604.05599 (docs/IMAGE2_MULTIHOP.md maps the parts):
 * End Node Alice, trusted nodes, End Node Bob.
 *
 * As there, a trusted node has a QKD device, a key store, an Arnika and a WireGuard for EACH of its two hops, so each hop has
 * a key of its own, and the PQC handshake goes from Rosenpass to Rosenpass INSIDE the hops' tunnels. Until 2026-12-29 this
 * figure had one of each per trusted node and drew the handshake as an arc past the tunnels. With more than two trusted nodes
 * only the first is drawn and the others are counted, so that the text stays readable on a laptop.
 *
 * The circled numbers are the paper's stages. What is lit follows paperSim's five phases (PHASE_OF_LAYER), which split the
 * paper's stage 3 into the hop tunnel and the handshake inside it; the row at the bottom names them. The PNG and the
 * recordings are taken from this figure.
 */
import type { ReactNode } from "react";
import { KeyIcon, LockIcon, T, Way, type Heads, type P } from "./archParts";
import { colors } from "../lib/commonStyles";
import { MAX_HOP_COUNT, PHASE_NAMES, PHASE_OF_LAYER } from "../lib/sim/paperSim";

/** One colour per paperSim phase, matching the boxes that phase lights. */
export const PHASE_COLOR: Record<number, string> = {
  [PHASE_OF_LAYER.qkd]: colors.success,       // green: QKD devices
  [PHASE_OF_LAYER.arnika]: colors.qkd,        // orange: key stores and Arnika
  [PHASE_OF_LAYER.wireguard]: colors.vpn,     // purple: WireGuard hop tunnel
  [PHASE_OF_LAYER.rosenpass]: colors.pqc,     // pink: Rosenpass PQC handshake
  [PHASE_OF_LAYER.data]: colors.danger,       // red: final data tunnel
};
/** The paper's stage for each phase of this page. */
export const STAGE_OF_PHASE: Readonly<Record<number, number>> = { 1: 1, 2: 2, 3: 3, 4: 3, 5: 4 };

export interface MultiHopTopologyProps {
  hopCount: number;       // number of Trusted Nodes between Alice and Bob
  currentPhase: number;   // 0=idle, 1..5
  failureLayer?: string | null;
  /** Number of cascade stages the injected layer triggers. */
  cascadeStages?: number;
  /** True when the simulation is not running, so the cascade is only armed. */
  idle?: boolean;
}

type Layer = keyof typeof PHASE_OF_LAYER;
const W = 118, H = 46, GAP = 100, END = 268, TRUSTED = 294, REST = 150;
/** The middles of the rows. The key store hangs on its device, as in the paper. */
const Y = { qkd: 77, kms: 119, arnika: 219, hop: 323, rosenpass: 407, final: 493, data: 575 } as const;
const TOP = 16, BOTTOM = 612, HEIGHT = 690;
/** The keys of the hops that are drawn, first to last. */
const HOP_KEYS = ["#2fb3b8", "#b9a5ff", "#ff9f7a", "#8bd450"];

/** One device stack: the middle of its boxes, its owner, and the hop whose keys it has. */
interface Stack { x: number; node: string; hop: number }

/** Where everything stands for so many trusted nodes. */
function plan(trusted: number) {
  const stacks: Stack[] = [], frames: { x: number; w: number; label: string; end: boolean }[] = [];
  const drawn = trusted > 2 ? 1 : trusted;
  let x = 10, rest: { x: number; count: number } | null = null, hop = 0;
  frames.push({ x, w: END, label: "End Node Alice", end: true });
  stacks.push({ x: x + 197, node: "Alice", hop });
  x += END + GAP;
  for (let i = 0; i < drawn; i++) {
    const label = `Trusted Node ${i + 1}`;
    frames.push({ x, w: TRUSTED, label, end: false });
    stacks.push({ x: x + 71, node: label, hop }, { x: x + TRUSTED - 71, node: label, hop: ++hop });
    x += TRUSTED + GAP;
    if (trusted > 2) { rest = { x: x + REST / 2, count: trusted - 1 }; x += REST + GAP; hop++; }
  }
  frames.push({ x, w: END, label: "End Node Bob", end: true });
  stacks.push({ x: x + END - 197, node: "Bob", hop });
  return { stacks, frames, rest, width: x + END + 10 };
}

/** How wide the figure has to be for its smallest text to be read: 8.8 px, as the other figures keep. */
export const chainMinWidth = (hopCount: number) => Math.round(plan(Math.max(0, Math.min(MAX_HOP_COUNT, hopCount))).width * (8.8 / 13));

export default function MultiHopTopologySvg({ hopCount, currentPhase, failureLayer, cascadeStages, idle }: MultiHopTopologyProps) {
  const { stacks, frames, rest, width } = plan(Math.max(0, Math.min(MAX_HOP_COUNT, hopCount)));
  const on = (layer: Layer) => currentPhase === PHASE_OF_LAYER[layer];
  const colourOf = (layer: Layer) => PHASE_COLOR[PHASE_OF_LAYER[layer]];
  const way = (layer: Layer) => ({ on: on(layer), moving: !idle, colour: colourOf(layer) });
  const alice = stacks[0], bob = stacks[stacks.length - 1];
  /** Rosenpass and the data stand beside the end node's stack, away from the hop. */
  const beside = (s: Stack) => s.x + (s === alice ? -1 : 1) * 126;
  const keyOf = (hop: number) => HOP_KEYS[Math.min(hop, HOP_KEYS.length - 1)];
  /** Each hop from stack to stack; a hop to the nodes that are left out ends at them. */
  const hops = rest
    ? [[alice, stacks[1]], [stacks[2], null], [null, bob]] as const
    : stacks.slice(0, -1).flatMap((s, i) => (i % 2 === 0 ? [[s, stacks[i + 1]] as const] : []));
  const from = (s: Stack | null) => (s ? s.x + W / 2 : rest!.x + REST / 2), to = (s: Stack | null) => (s ? s.x - W / 2 : rest!.x - REST / 2);
  const firstGap = (from(alice) + to(hops[0][1])) / 2, lastGap = (from(hops[hops.length - 1][0]) + to(bob)) / 2;

  const box = (name: string, node: string, x: number, y: number, layer: Layer, lines: ReactNode, w = W, h = H, lit = on(layer), colour = colourOf(layer)) => {
    const failed = failureLayer === layer;
    return (
      <g key={`${name}-${node}-${x}-${y}`} data-part={name} data-node={node} data-at={`${x},${y}`} data-size={`${w},${h}`} data-lit={lit || undefined}
         style={{ filter: failed ? `drop-shadow(0 0 7px ${colors.danger})` : lit ? `drop-shadow(0 0 6px ${colour})` : undefined }}>
        <rect x={x - w / 2} y={y - h / 2} width={w} height={h} rx={6} fill={colors.panelBg} />
        <rect x={x - w / 2} y={y - h / 2} width={w} height={h} rx={6} fill={colour} fillOpacity={lit ? 0.32 : 0.14}
              stroke={failed ? colors.danger : colour} strokeWidth={failed ? 2.6 : lit ? 2.2 : 1.2} />
        {lines}
      </g>
    );
  };
  const two = (x: number, y: number, a: string, b?: string, colour: string = colors.textPri) => (
    <>
      <text x={x} y={b ? y - 2 : y + 5} fontSize={a.length > 11 ? 12.5 : 14} fontWeight={700} fill={colour} textAnchor="middle">{a}</text>
      {b && <text x={x} y={y + 14} fontSize={13} fill={colors.textSec} textAnchor="middle">{b}</text>}
    </>
  );
  const link = (name: string, layer: Layer, ps: readonly P[], props: { dash?: string; width?: number; heads?: Heads } = {}) => (
    <g key={`${name}-${ps[0]}`} data-link={name} data-lit={on(layer) || undefined}><Way ps={ps} {...way(layer)} {...props} /></g>
  );
  const stage = (n: number, x: number, y: number, layers: Layer[]) => {
    const lit = layers.some(on), colour = colourOf(lit ? layers.find(on)! : layers[0]);
    return (
      <g data-stage={n}>
        <circle cx={x} cy={y} r={12} fill={lit ? colour : colors.panelBg} stroke={lit ? colour : colors.textSec} strokeWidth={1.6} />
        <text x={x} y={y + 5} fontSize={14} fontWeight={700} textAnchor="middle" fill={lit ? colors.bg : colors.textPri}>{n}</text>
      </g>
    );
  };
  /** Two lines with room between them for what goes through the tunnel. */
  const tunnel = (name: string, layer: Layer, x0: number, x1: number, y: number, colour: string) => (
    <g key={`${name}-${x0}`} data-link={name} data-heads="none" data-lit={on(layer) || undefined} stroke={colour} strokeWidth={on(layer) ? 3 : 2} opacity={on(layer) ? 1 : 0.6}>
      <line x1={x0} x2={x1} y1={y - 6} y2={y - 6} /><line x1={x0} x2={x1} y1={y + 6} y2={y + 6} />
    </g>
  );

  return (
    <svg id="paper-flow-topology-svg" viewBox={`0 -24 ${width} ${HEIGHT + 24}`} style={{ width: "100%", display: "block" }}
         role="img"
         // role="img" hides the text inside from assistive technology, so the label carries the failure as well as the subject
         // (checklist row 4.4b.14).
         aria-label={
           "Multi-hop trusted-node topology (Spooren et al. arXiv:2604.05599)"
           + (failureLayer
               ? `. ${failureLayer} failure`
                 + (cascadeStages ? `, ${cascadeStages}-stage cascade` : "")
                 + (idle ? ", armed; press Run" : ", cascade running")
               : "")
         }>
      <T x={width / 2} y={-5} size={17} bold colour={colors.warn}>A simulation in your browser, not a measurement</T>
      {frames.map((f) => (
        <g key={f.label} data-frame={f.label}>
          <rect x={f.x} y={TOP} width={f.w} height={(f.end ? BOTTOM : Y.hop + 50) - TOP} rx={14} fill={f.end ? "#0d1320" : "#0f1830"}
                stroke={f.end ? colors.borderLt : colors.accent} strokeWidth={1.4} />
          <text x={f.x + f.w / 2} y={40} fill={colors.textPri} fontSize={15} fontWeight={700} textAnchor="middle">{f.label}</text>
        </g>
      ))}
      {rest && (
        <g data-rest={rest.count}>
          <rect x={rest.x - REST / 2} y={TOP} width={REST} height={Y.hop + 50 - TOP} rx={14} fill="none" stroke={colors.accent} strokeWidth={1.4} strokeDasharray="6 5" />
          <text x={rest.x} y={150} fontSize={30} fill={colors.textPri} textAnchor="middle">…</text>
          <text x={rest.x} y={178} fontSize={12} fill={colors.textSec} textAnchor="middle">{rest.count} more trusted nodes,</text>
          <text x={rest.x} y={196} fontSize={13} fill={colors.textSec} textAnchor="middle">each like this one</text>
        </g>
      )}

      {/* Hops first: the boxes lie over the handshake that goes through them. */}
      {hops.map(([a, b], i) => (
        <g key={i} data-hop={i + 1}>
          {link("QKD Device>QKD Device", "qkd", [[from(a), Y.qkd], [to(b), Y.qkd]], { dash: "2 4", heads: "both" })}
          {link("Arnika>Arnika", "arnika", [[from(a), Y.arnika], [to(b), Y.arnika]], { dash: "7 4", heads: "both" })}
          {tunnel("VPN WireGuard>VPN WireGuard", "wireguard", from(a), to(b), Y.hop, colourOf("wireguard"))}
        </g>
      ))}
      {link("PQC Rosenpass>PQC Rosenpass", "rosenpass",
        [[beside(alice), Y.rosenpass - H / 2], [beside(alice), Y.hop], [beside(bob), Y.hop], [beside(bob), Y.rosenpass - H / 2]], { dash: "9 6", width: 2.4, heads: "both" })}
      {tunnel("Final VPN WireGuard>Final VPN WireGuard", "data", from(alice), to(bob), Y.final, colourOf("rosenpass"))}
      {link("DATA>DATA", "data", [[beside(alice), Y.data - 20], [beside(alice), Y.final], [beside(bob), Y.final], [beside(bob), Y.data - 20]], { dash: "7 5", heads: "both" })}

      {stacks.map((s, i) => {
        const side = i % 2 === 0 ? 1 : -1, key = keyOf(s.hop); // the key stands on the side of the hop it belongs to
        return (
          <g key={s.x}>
            {link("KMS Keystore>Arnika", "arnika", [[s.x, Y.kms + 20], [s.x, Y.arnika - H / 2]])}
            {link("Arnika>VPN WireGuard", "wireguard", [[s.x, Y.arnika + H / 2], [s.x, Y.hop - H / 2]])}
            <g data-key-of-hop={s.hop + 1}>
              <KeyIcon gap={false} x={s.x + side * 32} y={168} colour={key} /><KeyIcon gap={false} x={s.x + side * 32} y={270} colour={key} />
              {[168, 270].map((y) => <T key={y} x={s.x + side * 32} y={y + 20} size={12} colour={colors.textPri}>{`K${s.hop + 1}`}</T>)}
            </g>
            {box("KMS Keystore", s.node, s.x, Y.kms, "qkd", two(s.x, Y.kms + 2, "KMS Keystore", "ETSI 014"), 112, 42, on("arnika"))}
            {box("QKD Device", s.node, s.x, Y.qkd, "qkd", two(s.x, Y.qkd, "QKD Device"))}
            {box("Arnika", s.node, s.x, Y.arnika, "arnika", two(s.x, Y.arnika, "Arnika"))}
            {box("VPN WireGuard", s.node, s.x, Y.hop, "wireguard", two(s.x, Y.hop, "WireGuard", "VPN of the hop"))}
          </g>
        );
      })}
      {[alice, bob].map((s) => {
        const x = beside(s), pink = colourOf("rosenpass");
        return (
          <g key={s.node}>
            {link("PQC Rosenpass>Final VPN WireGuard", "rosenpass", [[x + (s === alice ? W / 2 : -W / 2), Y.rosenpass], [s.x, Y.rosenpass], [s.x, Y.final - H / 2]])}
            <KeyIcon gap={false} x={s.x + (s === alice ? 1 : -1) * 32} y={440} colour={pink} />
            {box("PQC Rosenpass", s.node, x, Y.rosenpass, "rosenpass", two(x, Y.rosenpass, "Rosenpass", "PQC"))}
            {box("Final VPN WireGuard", s.node, s.x, Y.final, "data", two(s.x, Y.final, "WireGuard", "VPN for the data"))}
            {box("DATA", s.node, x, Y.data, "data", two(x, Y.data, "DATA", "IPv4 / IPv6"), W, 40, on("data"), colors.textSec)}
          </g>
        );
      })}

      <g fontSize={13} textAnchor="end" fill={colors.textSec}>
        <text x={alice.x - 10} y={172}>Request QKD key</text>
        <text x={alice.x - 10} y={274}>Inject QKD key</text>
        <text x={alice.x - 8} y={Y.rosenpass + 42}>Inject PQC key</text>
      </g>
      <T x={firstGap} y={Y.qkd - 10} size={13} colour={colourOf("qkd")}>Quantum plane</T>
      <T x={firstGap} y={Y.arnika - 10} size={13} colour={colourOf("arnika")}>QKD key IDs</T>
      <T x={firstGap} y={Y.hop - 14} size={13} colour={colourOf("rosenpass")}>PQC handshake</T>
      <T x={width / 2} y={Y.final - 16} size={13}>Data exchange, ChaCha20-Poly1305</T>
      {stage(1, firstGap, Y.qkd - 34, ["qkd"])}
      {stage(2, firstGap, Y.arnika - 34, ["arnika"])}
      {stage(3, firstGap - 24, Y.hop - 48, ["wireguard", "rosenpass"])}
      <LockIcon x={firstGap + 24} y={Y.hop - 48} colour={keyOf(0)} on={on("wireguard") || on("rosenpass")} />
      <LockIcon x={lastGap} y={Y.hop - 48} colour={keyOf(bob.hop)} on={on("wireguard") || on("rosenpass")} />
      {stage(4, width / 2 - 24, Y.final - 48, ["data"])}
      <LockIcon x={width / 2 + 24} y={Y.final - 48} colour={colourOf("rosenpass")} on={on("data")} />

      {/* This page's phases, from paperSim, each with the paper's stage it belongs to. */}
      {PHASE_NAMES.map(({ phase, shortName }, i) => {
        const lit = currentPhase === phase, x = 14 + (i * (width - 20)) / PHASE_NAMES.length;
        return (
          <g key={phase} data-phase={phase} opacity={lit ? 1 : 0.75}>
            <rect x={x} y={626} width={(width - 20) / PHASE_NAMES.length - 8} height={26} rx={13} fill={lit ? PHASE_COLOR[phase] : "none"} stroke={PHASE_COLOR[phase]} strokeWidth={1.4} />
            <text x={x + ((width - 20) / PHASE_NAMES.length - 8) / 2} y={644} fontSize={12.5} textAnchor="middle" fill={lit ? colors.bg : PHASE_COLOR[phase]}>
              {phase}. {shortName} (stage {STAGE_OF_PHASE[phase]})
            </text>
          </g>
        );
      })}

      {failureLayer && (
        <g>
          <rect x={width / 2 - 220} y={HEIGHT - 28} width={440} height={22} rx={4} fill={colors.danger} opacity={0.85} />
          <text x={width / 2} y={HEIGHT - 12} fill="#fff" fontSize={13} textAnchor="middle" fontWeight={700}>
            {/* The cascade's length is what differs between the layers (row 4.4b.4). */}
            ⚠ {failureLayer} failure
            {cascadeStages ? ` — ${cascadeStages}-stage cascade` : ""}
            {idle ? " (armed; press Run)" : ""}
          </text>
        </g>
      )}
    </svg>
  );
}
