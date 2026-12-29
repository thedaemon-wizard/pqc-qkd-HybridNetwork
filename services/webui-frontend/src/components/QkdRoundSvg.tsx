import type { Ref } from "react";
import { DetectorIcon, SplitterIcon, T, Way } from "./archParts";
import { colors } from "../lib/commonStyles";
import { PROTOCOL_NAMES, stateLabel, type Round, type RoundProtocol } from "../lib/sim/qkdRounds";
import { angleOf, OPTICS, type Photon } from "../lib/sim/roundOptics";

/** A pulse: a carrier under a Gaussian envelope. */
export const PACKET = Array.from({ length: 41 }, (_, i) => { const t = i - 20; return `${i ? "L" : "M"}${t} ${(-9 * Math.exp(-((t / 9) ** 2)) * Math.cos(t * 0.95)).toFixed(2)}`; }).join("");
const BOX = { w: 80, h: 36 };
/** In which part of the round each link carries a photon. */
const PART_OF: Record<string, number> = { "Source>PolM": 0, channel: 1, "PolM>PBS": 2, "PDC>PC": 1, "PC>PBS": 2, "WCP>Pol-M": 0, "Pol-M>Decoy-IM": 0, "Decoy-IM>BS": 1 };
const SAID = { "psi-": "\u03c8\u2212", "psi+": "\u03c8+", none: "no result" } as const;

/** Puts a photon's drawing where it is, with its polarization's direction, or hides it. The page's frame loop calls it, outside React. */
export function placePhoton(g: SVGGElement | null, photon: Photon | undefined) {
  if (!g) return;
  if (!photon) { g.setAttribute("visibility", "hidden"); return; }
  g.setAttribute("transform", `translate(${photon.x.toFixed(1)} ${photon.y.toFixed(1)})`);
  g.setAttribute("data-state", photon.state ?? "none");
  g.setAttribute("visibility", "visible");
  const arrow = g.querySelector("[data-arrow]"), name = g.querySelector("[data-name]");
  arrow?.setAttribute("visibility", photon.state ? "inherit" : "hidden");
  if (photon.state) arrow?.setAttribute("transform", `translate(0 -24) rotate(${-angleOf(photon.state)})`);
  if (name) name.textContent = photon.state ?? "";
}

const IDEALISED = "Idealised round: no loss, no noise, no eavesdropper. Not a rate or a security test.";

/**
 * One round of a protocol for /qkd-protocols, on the optics of a published figure of it (lib/sim/roundOptics.ts; held to the figure
 * by lib/figures/figuresAreLikeTheirSources.test.ts). The photons are moved by the page's animation frame, outside React, and hidden
 * until then. An export is this element serialised, so it says inside itself that it is an idealised round.
 */
export default function QkdRoundSvg({ protocol, round, partIndex, photonRefs, compact, svgId = "qkd-round-svg", caption = IDEALISED, verdict: outcome, wrong = false }: {
  protocol: RoundProtocol;
  round: Round | null;
  /** The part of the round being shown, or null when it has played. */
  partIndex: number | null;
  photonRefs: Ref<SVGGElement>[];
  compact: boolean;
  /** /bb84 plays its engine's clicks on the same optics, under an id, a caption and an outcome of its own. */
  svgId?: string; caption?: string; verdict?: string; wrong?: boolean;
}) {
  const { W, H, frames, parts, links, coils, source } = OPTICS[protocol];
  const font = compact ? 16 : 13, small = compact ? 15 : 12;
  const shown = (i: number) => round !== null && (partIndex === null || partIndex >= i);
  // A detector clicks when the photons have arrived: they travel through the third part.
  const clicked = (name: string) => shown(3) && round!.clicks.includes(name);
  const lit = (name: string) => (name in PART_OF ? partIndex === PART_OF[name] : partIndex === 2 && round!.clicks.some((c) => name.endsWith(`>${c}`) || name === `BS>PBS${c[1]}`));
  const said = (who: "alice" | "bob") => `${round![who].basis} basis, ${round![who].bit} = ${stateLabel(round![who].basis, round![who].bit)}`;
  const aliceState = round && shown(protocol === "bbm92" ? 3 : 0) ? said("alice") : "";
  const bobState = round && shown(protocol === "mdi" ? 0 : 3) ? said("bob") : "";
  const verdict = outcome ?? (round && partIndex === null ? (round.kept ? `Kept: shared bit ${round.key}. ${round.why}.` : `Discarded: ${round.why}.`) : "");
  const clicks = shown(3) ? round!.clicks : [];
  const relay = protocol === "mdi" && shown(3) ? `${clicks.length > 1 ? `${clicks.join(" and ")} click` : `only ${clicks[0]} clicks`}: ${SAID[round!.relay!]}` : "";
  const foot = protocol === "mdi" ? 446 : 256;
  return (
    <svg id={svgId} viewBox={`0 0 ${W} ${H}`} role="img"
         aria-label={`${PROTOCOL_NAMES[protocol]}, ${caption === IDEALISED ? "one idealised round" : "one click"}, on the optics of ${source}. ${verdict}`}
         style={{ width: "100%", height: "auto", display: "block", background: colors.panelDark, borderRadius: 8 }}>
      <text x={W / 2} y={compact ? 22 : 18} textAnchor="middle" fontSize={small} fontWeight={600} fill={colors.warn}>
        {caption}
      </text>
      {frames.map((f) => (
        <g key={f.label} data-frame={f.label}>
          <rect x={f.x} y={f.y} width={f.w} height={f.h} rx={10} fill="none" stroke={f.trusted ? colors.success : colors.danger} strokeWidth={1.4} strokeDasharray={f.trusted ? undefined : "6 4"} />
          <T x={protocol === "mdi" ? f.x + f.w / 2 : f.x + 32} y={protocol === "mdi" && f.trusted ? f.y + f.h - 6 : f.y + 18} size={font} colour={colors.textPri} bold>{f.label}</T>
        </g>
      ))}
      {links.map((l) => (
        <g key={`${l.name}-${l.ps[0]}`} data-link={l.name}><Way ps={l.ps} colour={colors.accent} on={lit(l.name)} moving={false} heads={l.heads} /></g>
      ))}
      {coils.map(([x, y]) => (
        <g key={x} data-mark="fibre" fill="none" stroke={partIndex === 1 ? colors.accent : colors.borderLt} strokeWidth={2}><circle cx={x} cy={y - 14} r={14} /><circle cx={x + 5} cy={y - 14} r={14} /></g>
      ))}
      {parts.map((p) => {
        const click = clicked(p.name), key = `${p.name}-${p.node}`, label = p.name.replace(/^PBS[12]$/, "PBS");
        const size = p.kind === "box" ? [BOX.w, BOX.h] : p.kind === "splitter" ? [38, 38] : [28, 28];
        const [lx, ly] = p.kind === "splitter" ? [p.x, p.y - ((p.turn ?? 0) % 90 ? 32 : 26)] : protocol === "mdi" ? [p.x + (p.x < 450 ? -30 : 30), p.y + 5] : p.turn === 90 ? [p.x + 38, p.y + 6] : [p.x, p.y - 22];
        return (
          <g key={key} data-part={label} data-node={p.node} data-at={`${p.x},${p.y}`} data-size={size.join(",")} data-click={click || undefined}>
            {p.kind === "box" ? <>
              <rect x={p.x - BOX.w / 2} y={p.y - BOX.h / 2} width={BOX.w} height={BOX.h} rx={6} fill={colors.panelBg} stroke={colors.accent} strokeWidth={1.4} />
              <T x={p.x} y={p.y + 5} size={font} colour={colors.textPri}>{label}</T>
            </> : <>
              {p.kind === "splitter" ? <SplitterIcon x={p.x} y={p.y} turn={p.turn} on={partIndex === 2} /> : <DetectorIcon x={p.x} y={p.y} turn={p.turn ?? 0} on={click} />}
              <T x={lx} y={ly} size={small} colour={click ? "#f2c14e" : colors.textSec} bold={click}>{label}</T>
            </>}
          </g>
        );
      })}
      {protocol === "bbm92" && round && partIndex !== null && partIndex < 2 && (
        <g data-mark="entangled"><path d="M335 92Q450 40 565 92" fill="none" stroke={colors.qkd} strokeWidth={1.6} strokeDasharray="3 4" />
          <T x={450} y={58} size={small} colour={colors.qkd}>one entangled pair: neither photon has a polarization of its own</T></g>
      )}
      {[0, 1].map((i) => (
        <g key={i} ref={photonRefs[i]} data-photon={i} visibility="hidden">
          <path d={PACKET} fill="none" stroke={colors.qkd} strokeWidth={2.2} />
          <g data-arrow stroke={colors.textPri} strokeWidth={2} fill="none"><path d="M-11 0H11M-7 -4L-11 0L-7 4M7 -4L11 0L7 4" /></g>
          <text data-name="" x={20} y={-19} fontSize={small} fontWeight={700} fill={colors.textPri} />
        </g>
      ))}
      <text x={protocol === "mdi" ? 225 : 155} y={protocol === "mdi" ? 345 : foot} textAnchor={protocol === "mdi" ? "end" : "middle"} fontSize={small} fill={colors.textSec}>{aliceState}</text>
      <text x={protocol === "mdi" ? 675 : 725} y={protocol === "mdi" ? 345 : foot} textAnchor={protocol === "mdi" ? "start" : "middle"} fontSize={small} fill={colors.textSec}>{bobState}</text>
      {relay && <T x={450} y={80} size={font} colour={round!.relay === "none" ? colors.danger : colors.success} bold>{relay}</T>}
      <text x={W / 2} y={H - 10} textAnchor="middle" fontSize={font} fontWeight={600} fill={wrong ? colors.danger : round?.kept ? colors.success : colors.textSec}>{verdict}</text>
    </svg>
  );
}
