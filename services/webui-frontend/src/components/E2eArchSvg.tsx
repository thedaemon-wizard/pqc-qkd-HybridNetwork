import { useEffect, useRef, type ReactNode } from "react";
import { useNavigate } from "react-router";
import { colors } from "../lib/commonStyles";
import { usePrefersReducedMotion } from "../lib/layout";
import type { E2ELayer } from "../lib/sim/e2eSim";

/**
 * The architecture of /e2e, after the figure "QKD-PQC-functions" of the arnika README (docs/IMAGE1_VPN_SCOPE.md maps the
 * parts). Site B is Site A mirrored about the divider: every position is Site A's, and `m` mirrors it.
 *
 * What is lit follows what e2eSim does in each step, mode and failure, not the step's number alone:
 *   step 1  the quantum channel and both QKD devices, unless the QKD layer is down;
 *   step 2  the key stores, the QKD key and its key_ID, and arnika, only when a QKD key is drawn: not in mode B, not with
 *           the QKD layer down;
 *   step 3  ML-KEM and its exchange, only when a PQC secret is made: not in mode A, not with that layer down; the HKDF and
 *           the way from it to the VPN when either key is there, unless the failure is fatal;
 *   step 4  WireGuard and the tunnel, unless the failure is fatal.
 * The PNG and the recordings are taken from this figure, so it has to say what the run did.
 */
const W = 1240, H = 520, MID = W / 2;
const Y = { box: 236, boxH: 84, kms: 212, qkd: 318, pqcLane: 392, idLane: 432, quantumLane: 494 };
const KMS = { x: 34, w: 112, h: 92 };
const ARNIKA = { x: 236, w: 128 }, PQC = { x: 382, w: 92 }, VPN = { x: 492, w: 106 };
const HKDF = { x: ARNIKA.x + 62, y: Y.box + 42 };
export const MODE_COLOR: Record<"A" | "B" | "C", string> = { A: colors.qkd, B: "#ff5c93", C: "#ff6b6b" };
const KEY_ID = colors.success, FRAME = { qkd: colors.accent, vpn: colors.danger, sae: colors.vpn };
/** Where each mode's key enters the VPN function, and how high its way there runs. */
const WAY = { A: { x: VPN.x + 84, y: 118 }, B: { x: VPN.x + 54, y: 146 }, C: { x: VPN.x + 22, y: 174 } } as const;
const KEY_NAME = { A: "QKD key", B: "PQC key", C: "QKD + PQC" } as const;

type P = readonly [number, number];
const path = (ps: readonly P[]) => ps.map(([x, y], i) => `${i ? "L" : "M"}${x} ${y}`).join("");

/** A way that something takes, with an arrowhead at its end and, while it is lit and the run runs, a dot going along it. */
function Way({ ps, colour, on, moving, dash, width = 2, head = true }: {
  ps: readonly P[]; colour: string; on: boolean; moving: boolean; dash?: string; width?: number; head?: boolean;
}) {
  const dot = useRef<SVGCircleElement>(null);
  const still = usePrefersReducedMotion();
  const d = path(ps);
  useEffect(() => {
    if (!on || !moving || still || !dot.current?.animate) return;
    const at = ps.map((p, i) => (i ? Math.hypot(p[0] - ps[i - 1][0], p[1] - ps[i - 1][1]) : 0));
    const whole = at.reduce((a, b) => a + b, 0);
    let run = 0;
    const frames = ps.map(([x, y], i) => ({ transform: `translate(${x}px,${y}px)`, offset: (run += at[i]) / whole }));
    const a = dot.current.animate(frames, { duration: 700, iterations: Infinity });
    return () => a.cancel();
  }, [d, on, moving, still]); // eslint-disable-line react-hooks/exhaustive-deps
  const [[x0, y0], [x1, y1]] = [ps[ps.length - 2], ps[ps.length - 1]];
  const turn = (Math.atan2(y1 - y0, x1 - x0) * 180) / Math.PI;
  return (
    <g opacity={on ? 1 : 0.45}>
      <path d={d} fill="none" stroke={colour} strokeWidth={on ? width + 1 : width} strokeDasharray={dash} strokeLinejoin="round" />
      {head && <path d="M0 0L-9 -4.5V4.5Z" transform={`translate(${x1} ${y1}) rotate(${turn})`} fill={colour} />}
      {on && moving && !still && <circle ref={dot} r={5} fill={colors.textPri} stroke={colour} strokeWidth={2} />}
    </g>
  );
}

/** Where a part of the figure leads. For the pointer: the guide under the cycle has the same links, for every reader. */
export const PART_PAGES = {
  qkd: { to: "/bb84", says: "BB84 Live: a run of the quantum layer" }, kms: { to: "/protocol-lab", says: "Protocol Lab: keys through ETSI 014 and over a network" },
  arnika: { to: "/?tab=rotation", says: "Key rotation: what arnika does in the running stack" }, pqc: { to: "/pqc", says: "PQC Validator: ML-KEM in your browser" },
  vpn: { to: "/vpn", says: "VPN Protocols: the running lanes" },
} as const;

function Box({ x, y, w, h, colour, on, part, children }: {
  x: number; y: number; w: number; h: number; colour: string; on: boolean; part: keyof typeof PART_PAGES; children: ReactNode;
}) {
  const go = useNavigate();
  return (
    <g data-to={PART_PAGES[part].to} onClick={() => go(PART_PAGES[part].to)} style={{ cursor: "pointer" }}>
      <title>{PART_PAGES[part].says}</title>
      <rect x={x} y={y} width={w} height={h} rx={8} fill={colour} fillOpacity={on ? 0.26 : 0.1} stroke={colour} strokeWidth={on ? 3 : 1.3} />
      {children}
    </g>
  );
}
const T = ({ x, y, size = 14, colour = colors.textSec, bold, children }: { x: number; y: number; size?: number; colour?: string; bold?: boolean; children: ReactNode }) => (
  <text x={x} y={y} fontSize={size} fontWeight={bold ? 700 : 400} fill={colour} textAnchor="middle"
        stroke={colors.panelBg} strokeWidth={4} paintOrder="stroke">{children}</text>
);
/** A key: ring, shaft and two teeth, on a gap in the line it lies on. */
const KeyIcon = ({ x, y, colour }: { x: number; y: number; colour: string }) => (
  <g transform={`translate(${x} ${y})`} stroke={colour} strokeWidth={2.4} fill="none">
    <rect x={-19} y={-9} width={38} height={18} fill={colors.panelBg} stroke="none" />
    <circle cx={-8} cy={0} r={5} /><path d="M-3 0H12M8 0V5M12 0V5" />
  </g>
);

function Site({ side, mode, on, moving }: {
  side: "a" | "b"; mode: "A" | "B" | "C"; moving: boolean;
  on: ReturnType<typeof litParts>;
}) {
  /** Site A's x, or its mirror. */
  const m = (x: number) => (side === "a" ? x : W - x);
  const left = (x: number, w: number) => (side === "a" ? x : W - x - w);
  const ps = (...p: P[]): P[] => p.map(([x, y]) => [m(x), y] as const);
  const box = { h: Y.boxH, y: Y.box };
  const way = (k: "A" | "B" | "C") => {
    const from = k === "A" ? ARNIKA.x + 26 : k === "B" ? ARNIKA.x + 104 : HKDF.x;
    return ps([from, k === "C" ? HKDF.y - 19 : Y.box], [from, WAY[k].y], [WAY[k].x, WAY[k].y], [WAY[k].x, Y.box]);
  };
  return (
    <g>
      <rect x={left(14, 152)} y={96} width={152} height={330} rx={8} fill="none" stroke={FRAME.qkd} strokeWidth={1.4} strokeDasharray="6 4" />
      {["Quantum key", "distribution", "infrastructure"].map((l, i) => <T key={l} x={m(90)} y={122 + i * 18} colour={FRAME.qkd}>{l}</T>)}
      <rect x={left(220, 390)} y={82} width={390} height={262} rx={8} fill="none" stroke={FRAME.sae} strokeWidth={1.4} strokeDasharray="6 4" />
      <T x={m(415)} y={100} size={13} colour="#a08cff">Secure Application Entity</T>
      <T x={m(415)} y={40} size={18} colour={colors.textPri} bold>{side === "a" ? "Site A" : "Site B"}</T>

      {/* The three ways a key can take to the VPN. The mode's own is the one that is used. */}
      {(["A", "B", "C"] as const).map((k) => (
        <g key={k} opacity={k === mode ? 1 : 0.35}>
          <Way ps={way(k)} colour={MODE_COLOR[k]} on={k === mode && on.hkdf} moving={moving} dash={k === "C" ? undefined : "3 4"} />
        </g>
      ))}
      <KeyIcon x={m(430)} y={WAY[mode].y} colour={MODE_COLOR[mode]} />
      <T x={m(430)} y={208} size={13} colour={MODE_COLOR[mode]}>{mode}: {KEY_NAME[mode]}</T>

      <Box part="kms" x={left(KMS.x, KMS.w)} y={Y.kms} w={KMS.w} h={KMS.h} colour={colors.success} on={on.qkd}>
        <g transform={`translate(${m(90)} ${Y.kms + 24})`} stroke={colors.success} strokeWidth={1.6} fill="none">
          <ellipse cx={0} cy={-8} rx={12} ry={4} /><path d="M-12 -8V8A12 4 0 0 0 12 8V-8M-12 0A12 4 0 0 0 12 0" />
        </g>
        <T x={m(90)} y={Y.kms + 60} colour={colors.textPri} bold>KMS keystore</T><T x={m(90)} y={Y.kms + 79} size={13}>ETSI 014</T>
      </Box>
      <Box part="qkd" x={left(KMS.x, KMS.w)} y={Y.qkd} w={KMS.w} h={62} colour={colors.accent} on={on.quantum}>
        <path d={`M${m(90) - 24} ${Y.qkd + 22}q6 -12 12 0t12 0t12 0t12 0`} fill="none" stroke={colors.accent} strokeWidth={2} />
        <T x={m(90)} y={Y.qkd + 48} colour={colors.textPri} bold>QKD</T>
      </Box>

      <Way ps={ps([KMS.x + KMS.w, Y.box + 42], [HKDF.x - 19, Y.box + 42])} colour={MODE_COLOR.A} on={on.qkd} moving={moving} />
      <Way ps={ps([ARNIKA.x, Y.box + 70], [KMS.x + KMS.w, Y.box + 70])} colour={KEY_ID} on={on.qkd} moving={moving} dash="5 3" />
      <T x={m(191)} y={Y.box + 32} size={13} colour={MODE_COLOR.A}>QKD key</T>
      <T x={m(191)} y={Y.box + 90} size={13} colour={KEY_ID}>key_ID</T>

      <Box part="arnika" x={left(ARNIKA.x, ARNIKA.w)} {...box} w={ARNIKA.w} colour={colors.qkd} on={on.qkd || on.hkdf}>
        <T x={m(ARNIKA.x + 64)} y={Y.box + 76} colour={colors.textPri} bold>arnika</T>
      </Box>
      <Box part="pqc" x={left(PQC.x, PQC.w)} {...box} w={PQC.w} colour={MODE_COLOR.B} on={on.pqc}>
        <T x={m(PQC.x + 46)} y={Y.box + 38} colour={colors.textPri} bold>ML-KEM</T><T x={m(PQC.x + 46)} y={Y.box + 58} size={12}>PQC function</T>
      </Box>
      <Way ps={ps([PQC.x, Y.box + 42], [HKDF.x + 19, Y.box + 42])} colour={MODE_COLOR.B} on={on.pqc} moving={moving} />
      <g pointerEvents="none">
        <circle cx={m(HKDF.x)} cy={HKDF.y} r={19} fill={on.hkdf ? MODE_COLOR.C : colors.panelBg} stroke={MODE_COLOR.C} strokeWidth={2} />
        <text x={m(HKDF.x)} y={HKDF.y + 1} fontSize={11.5} fontWeight={700} textAnchor="middle" fill={on.hkdf ? colors.bg : colors.textPri}>HKDF</text>
        <text x={m(HKDF.x)} y={HKDF.y + 12} fontSize={9.5} textAnchor="middle" fill={on.hkdf ? colors.bg : colors.textSec}>SHA3</text>
      </g>
      <Box part="vpn" x={left(VPN.x, VPN.w)} {...box} w={VPN.w} colour="#a08cff" on={on.data}>
        <T x={m(VPN.x + 53)} y={Y.box + 38} colour={colors.textPri} bold>WireGuard</T><T x={m(VPN.x + 53)} y={Y.box + 58} size={12}>VPN function</T>
      </Box>

      <Way ps={ps([PQC.x + 46, Y.box + Y.boxH], [PQC.x + 46, Y.pqcLane], [MID, Y.pqcLane])} colour={MODE_COLOR.B} on={on.pqc} moving={moving} />
      <Way ps={ps([ARNIKA.x + 64, Y.box + Y.boxH], [ARNIKA.x + 64, Y.idLane], [MID, Y.idLane])} colour={KEY_ID} on={on.qkd} moving={moving} dash="5 3" />
      <Way ps={ps([90, Y.qkd + 62], [90, Y.quantumLane], [MID, Y.quantumLane])} colour={colors.accent} on={on.quantum} moving={moving} dash="2 5" />
      <Way ps={ps([VPN.x + VPN.w, Y.box + 42], [MID - 20, Y.box + 42])} colour="#a08cff" on={on.data} moving={moving} width={4} head={false} />
    </g>
  );
}

/** The parts that are lit; the comment at the top of the file says why. */
export function litParts(mode: "A" | "B" | "C", step: number, failedLayer: E2ELayer | null, fatal: boolean) {
  const qkdLeg = mode !== "B" && failedLayer !== "qkd";
  const pqcLeg = mode !== "A" && failedLayer !== "pqc";
  return {
    quantum: step === 1 && failedLayer !== "qkd", qkd: step === 2 && qkdLeg, pqc: step === 3 && pqcLeg,
    hkdf: step === 3 && (qkdLeg || pqcLeg) && !(fatal && failedLayer !== "data"), data: step === 4 && !fatal,
  };
}

export default function E2eArchSvg({ mode, step, moving, failedLayer, fatal }: {
  mode: "A" | "B" | "C"; step: number; moving: boolean; failedLayer: E2ELayer | null; fatal: boolean;
}) {
  const on = litParts(mode, step, failedLayer, fatal);
  return (
    <svg id="e2e-arch-svg" viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", display: "block" }} role="img"
         aria-label={`Two sites, each with a QKD key store, arnika, ML-KEM and WireGuard. Mode ${mode}: the VPN's key is the ${KEY_NAME[mode]} key`}>
      <rect x={196} y={60} width={W - 392} height={396} rx={8} fill="none" stroke={FRAME.vpn} strokeWidth={1.4} strokeDasharray="6 4" />
      <line x1={MID} x2={MID} y1={24} y2={H - 6} stroke={colors.borderLt} strokeWidth={1.5} strokeDasharray="6 5" />
      <Site side="a" mode={mode} on={on} moving={moving} />
      <Site side="b" mode={mode} on={on} moving={moving} />
      <T x={MID} y={66} size={15} colour="#ff8a8a">VPN scope</T>
      <T x={MID} y={Y.pqcLane - 8} colour={MODE_COLOR.B}>PQC key exchange</T>
      <T x={MID} y={Y.idLane - 8} colour={KEY_ID}>QKD key_ID exchange, between the two arnikas</T>
      <T x={MID} y={Y.quantumLane - 8} colour={colors.accent}>quantum channel</T>
      <g transform={`translate(${MID} ${Y.box + 42})`}>
        <circle r={20} fill={on.data ? "#a08cff" : colors.panelBg} stroke="#a08cff" strokeWidth={2} />
        <rect x={-7} y={-2} width={14} height={11} rx={2} fill={on.data ? colors.bg : "#a08cff"} />
        <path d="M-4.5 -2V-6A4.5 4.5 0 0 1 4.5 -6V-2" fill="none" stroke={on.data ? colors.bg : "#a08cff"} strokeWidth={2} />
      </g>
      <T x={MID} y={Y.box + Y.boxH + 17} size={13} colour="#a08cff">VPN tunnel</T>
    </svg>
  );
}
