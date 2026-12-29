import { type ReactNode } from "react";
import { useNavigate } from "react-router";
import { BadgeIcon, KeyIcon, PipeIcon, PolarizationIcon, T, Way, type P } from "./archParts";
import { colors } from "../lib/commonStyles";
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
const KEY_NAME = { A: "QKD key", B: "PQC key", C: "QKD + PQC key" } as const;
/** What the source figure calls each part. */
const PART_NAME = { qkd: "QKD", kms: "KMS Keystore", arnika: "KEY-CONTROL", pqc: "PQC function", vpn: "VPN function" } as const;
/** The source figure's lettered circles: A, B and C on the ways to the VPN, E on the interface to the key store. */
const Mark = ({ x, y, letter, colour }: { x: number; y: number; letter: "A" | "B" | "C" | "E"; colour: string }) => (
  <g data-mark={letter}>
    <circle cx={x} cy={y} r={11} fill={colors.panelBg} stroke={colour} strokeWidth={2} />
    <text x={x} y={y + 5} fontSize={14} fontWeight={700} textAnchor="middle" fill={colour}>{letter}</text>
  </g>
);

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
    <g data-to={PART_PAGES[part].to} data-part={PART_NAME[part]} data-node={x + w / 2 < MID ? "a" : "b"} data-at={`${x + w / 2},${y + h / 2}`} data-size={`${w},${h}`} onClick={() => go(PART_PAGES[part].to)} style={{ cursor: "pointer" }}>
      <title>{PART_PAGES[part].says}</title>
      <rect x={x} y={y} width={w} height={h} rx={8} fill={colour} fillOpacity={on ? 0.26 : 0.1} stroke={colour} strokeWidth={on ? 3 : 1.3} />
      {children}
    </g>
  );
}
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
      <rect x={left(14, 146)} y={96} width={146} height={330} rx={8} fill="none" stroke={FRAME.qkd} strokeWidth={1.4} strokeDasharray="6 4" />
      {["Quantum key", "distribution", "infrastructure"].map((l, i) => <T key={l} x={m(90)} y={122 + i * 18} colour={FRAME.qkd}>{l}</T>)}
      <rect x={left(220, 390)} y={82} width={390} height={262} rx={8} fill="none" stroke={FRAME.sae} strokeWidth={1.4} strokeDasharray="6 4" />
      <T x={m(415)} y={100} size={13} colour="#a08cff">Secure Application Entity</T>
      <T x={m(415)} y={40} size={18} colour={colors.textPri} bold>{side === "a" ? "Site A" : "Site B"}</T>

      {/* The three ways a key can take to the VPN. The mode's own is the one that is used. */}
      {(["A", "B", "C"] as const).map((k) => (
        <g key={k} data-link={`way ${k}`} opacity={k === mode ? 1 : 0.6}>
          <Way ps={way(k)} colour={MODE_COLOR[k]} on={k === mode && on.hkdf} moving={moving} dash={k === "C" ? undefined : "3 4"} />
          <KeyIcon x={m(388)} y={WAY[k].y} colour={MODE_COLOR[k]} />
          <T x={m(k === "C" ? 462 : 438)} y={WAY[k].y + 5} size={13} colour={MODE_COLOR[k]} bold={k === mode}>{KEY_NAME[k]}</T>
          <Mark x={m(WAY[k].x)} y={Y.box - 28} letter={k} colour={MODE_COLOR[k]} />
        </g>
      ))}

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

      <g data-link="QKD key">
        <Way ps={ps([KMS.x + KMS.w, Y.box + 42], [HKDF.x - 19, Y.box + 42])} colour={MODE_COLOR.A} on={on.qkd} moving={moving} />
        <KeyIcon x={m(196)} y={Y.box + 42} colour={MODE_COLOR.A} />
      </g>
      <g data-link="key_ID"><Way ps={ps([ARNIKA.x, Y.box + 70], [KMS.x + KMS.w, Y.box + 70])} colour={KEY_ID} on={on.qkd} moving={moving} dash="5 3" /><BadgeIcon x={m(196)} y={Y.box + 68} colour={KEY_ID} /></g>
      <Mark x={m(161)} y={Y.box + 4} letter="E" colour="#f2c14e" />
      <T x={m(194)} y={Y.box + 28} size={12} colour={MODE_COLOR.A}>QKD key</T>
      <T x={m(196)} y={Y.box + 99} size={12} colour={KEY_ID}>key_ID</T>

      <Box part="arnika" x={left(ARNIKA.x, ARNIKA.w)} {...box} w={ARNIKA.w} colour={colors.qkd} on={on.qkd || on.hkdf}>
        <T x={m(ARNIKA.x + 64)} y={Y.box + 76} colour={colors.textPri} bold>arnika</T>
      </Box>
      <Box part="pqc" x={left(PQC.x, PQC.w)} {...box} w={PQC.w} colour={MODE_COLOR.B} on={on.pqc}>
        <T x={m(PQC.x + 46)} y={Y.box + 38} colour={colors.textPri} bold>ML-KEM</T><T x={m(PQC.x + 46)} y={Y.box + 58} size={12}>PQC function</T>
      </Box>
      <g data-link="PQC key"><Way ps={ps([PQC.x, Y.box + 42], [HKDF.x + 19, Y.box + 42])} colour={MODE_COLOR.B} on={on.pqc} moving={moving} /></g>
      <g pointerEvents="none" data-part="HKDF" data-node={side} data-at={`${m(HKDF.x)},${HKDF.y}`} data-size="38,38">
        <circle cx={m(HKDF.x)} cy={HKDF.y} r={19} fill={on.hkdf ? MODE_COLOR.C : colors.panelBg} stroke={MODE_COLOR.C} strokeWidth={2} />
        <text x={m(HKDF.x)} y={HKDF.y - 1} fontSize={11.5} fontWeight={700} textAnchor="middle" fill={on.hkdf ? colors.bg : colors.textPri}>HKDF</text>
        <text x={m(HKDF.x)} y={HKDF.y + 12} fontSize={11.5} textAnchor="middle" fill={on.hkdf ? colors.bg : colors.textSec}>SHA3</text>
      </g>
      <Box part="vpn" x={left(VPN.x, VPN.w)} {...box} w={VPN.w} colour="#a08cff" on={on.data}>
        <T x={m(VPN.x + 53)} y={Y.box + 38} colour={colors.textPri} bold>WireGuard</T><T x={m(VPN.x + 53)} y={Y.box + 58} size={12}>VPN function</T>
      </Box>

      <g data-link="PQC key exchange"><Way ps={ps([PQC.x + 46, Y.box + Y.boxH], [PQC.x + 46, Y.pqcLane], [MID, Y.pqcLane])} colour={MODE_COLOR.B} on={on.pqc} moving={moving} heads="both" /><KeyIcon x={m(MID - 96)} y={Y.pqcLane} colour={MODE_COLOR.B} /></g>
      <g data-link="key_ID exchange"><Way ps={ps([ARNIKA.x + 64, Y.box + Y.boxH], [ARNIKA.x + 64, Y.idLane], [MID, Y.idLane])} colour={KEY_ID} on={on.qkd} moving={moving} dash="5 3" heads="both" /><BadgeIcon x={m(MID - 176)} y={Y.idLane} colour={KEY_ID} /></g>
      <g data-link="quantum channel"><Way ps={ps([90, Y.qkd + 62], [90, Y.quantumLane], [MID, Y.quantumLane])} colour={colors.accent} on={on.quantum} moving={moving} dash="2 5" heads="both" /><PolarizationIcon x={m(MID - 96)} y={Y.quantumLane} colour={colors.accent} /></g>
      <g data-link="VPN tunnel"><Way ps={ps([VPN.x + VPN.w, Y.box + 42], [MID - 20, Y.box + 42])} colour="#a08cff" on={on.data} moving={moving} width={4} heads="none" /></g>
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
    <svg id="e2e-arch-svg" viewBox={`0 -24 ${W} ${H + 24}`} style={{ width: "100%", display: "block" }} role="img"
         aria-label={`Two sites, each with a QKD key store, arnika, ML-KEM and WireGuard. Mode ${mode}: the VPN's key is the ${KEY_NAME[mode]}`}>
      <T x={MID} y={-5} size={16} bold colour={colors.warn}>A simulation in your browser, not a measurement</T>
      <rect x={164} y={60} width={W - 328} height={396} rx={8} fill="none" stroke={FRAME.vpn} strokeWidth={1.4} strokeDasharray="6 4" />
      <line x1={MID} x2={MID} y1={24} y2={H - 6} stroke={colors.borderLt} strokeWidth={1.5} strokeDasharray="6 5" />
      <Site side="a" mode={mode} on={on} moving={moving} />
      <Site side="b" mode={mode} on={on} moving={moving} />
      <T x={MID} y={66} size={15} colour="#ff8a8a">VPN scope</T>
      <T x={MID} y={Y.pqcLane - 8} colour={MODE_COLOR.B}>PQC key exchange</T>
      <T x={MID} y={Y.idLane - 8} colour={KEY_ID}>QKD key_ID exchange, between the two arnikas</T>
      <T x={MID} y={Y.quantumLane - 8} colour={colors.accent}>quantum channel</T>
      <PipeIcon x={MID} y={Y.box + 42} colour="#a08cff" on={on.data} />
      <T x={MID} y={Y.box + Y.boxH + 17} size={13} colour="#a08cff">VPN tunnel</T>
    </svg>
  );
}
