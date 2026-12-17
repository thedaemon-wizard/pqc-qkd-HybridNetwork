import { colors } from "../lib/commonStyles";
import { replayLine, shownUpTo, type ReplayStep } from "../lib/replay/replay";
import { CvQkdIcon } from "./CvQkdArchitectureIcons";
import { dotPositions, fmtDbm, fmtNoise, fmtRate, litDots, type RamanState } from "../lib/replay/ramanSteps";

/** The figure's id, which the page's PNG export captures. */
export const RAMAN_SVG_ID = "cvqkd-raman-svg";
/** Dots per direction at most: all are lit once that direction's noise alone would end the key. */
export const DOTS = 60;

const WIDE = { W: 720, H: 312, left: 112, right: 608, fibreY: 116, gaugeY: 214, font: 12, small: 11 } as const;
const NARROW = { W: 360, H: 396, left: 34, right: 326, fibreY: 152, gaugeY: 266, font: 13, small: 12 } as const;

/**
 * /cv-qkd's replay: the fibre between Alice and Bob at one length, the classical channels
 * with and against the signal at the step's power, the Raman photons they scatter into the
 * quantum channel's mode, and a gauge of the excess noise at the channel input against the
 * noise at which the key ends (docs/keyrate.md section 10).
 *
 * Dots stand for the Raman noise, not for photons one by one: the forward noise's are
 * spread along the fibre, whose every kilometre sends the receiver the same, and the
 * backward noise's gather at Bob's end; each direction lights all its dots once its noise
 * alone would use up what the key can bear. With motion allowed the dots fade in and the
 * gauge's bars grow, by CSS transitions alone, so a tab that is left keeps no timer or
 * frame; with "reduce motion" asked for each step shows at once. An export is this element
 * serialised, so it says inside itself that it is a simulation in the browser, not a measurement.
 */
export default function RamanFibreSvg({ steps, cursor: asked, dark, states, lengthKm, alphaDbPerKm, forwardChannels,
                                        backwardChannels, reducedMotion, narrow }: {
  steps: readonly ReplayStep[];
  cursor: number;
  /** The state before the first step: no classical light. */
  dark: RamanState;
  states: readonly RamanState[];
  lengthKm: number;
  alphaDbPerKm: number;
  forwardChannels: number;
  backwardChannels: number;
  reducedMotion: boolean;
  narrow: boolean;
}) {
  const v = narrow ? NARROW : WIDE;
  const cursor = shownUpTo(steps, asked);
  const s = cursor >= 0 ? states[cursor] : dark;
  const motion = (what: string) => (reducedMotion ? "none" : what);
  const span = v.right - v.left;
  const title = `Raman noise from the classical channels over ${lengthKm} km of fibre`;
  const label = `${title}. ${replayLine(steps, { count: steps.length, cursor: asked, playing: false })}`;

  // The gauge: the null-key noise three quarters of the way along, the bars clipped at its end.
  const scale = s.nullKey !== null && s.nullKey > 0 ? (0.75 * span) / s.nullKey : span / Math.max(s.total, 1e-12);
  const wOf = (x: number) => Math.max(0, Math.min(span, x * scale));
  const w0 = wOf(s.xi0);
  const wf = Math.min(span - w0, wOf(s.forward));
  const wb = Math.min(span - w0 - wf, wOf(s.backward));
  const over = s.nullKey === null || s.total > s.nullKey;
  const nullX = s.nullKey !== null && s.nullKey > 0 ? v.left + 0.75 * span : null;

  const fDots = dotPositions("forward", DOTS, lengthKm, alphaDbPerKm);
  const bDots = dotPositions("backward", DOTS, lengthKm, alphaDbPerKm);
  const fLit = litDots(s.forward, s, DOTS);
  const bLit = litDots(s.backward, s, DOTS);
  // A channel's line thickens with its power, from 1 px at -20 dBm to 6 px at +10 dBm.
  const width = s.powerDbm === null ? 0 : Math.max(0.8, Math.min(6, 1 + (s.powerDbm + 20) / 6));
  const power = s.powerDbm === null ? "off before the first step" : `${fmtDbm(s.powerDbm)} each`;
  const plural = (n: number) => (narrow ? `${n}` : `${n} classical channel${n === 1 ? "" : "s"}`);

  const gy = v.gaugeY;
  // What the step leaves of the key, one line wide and two on a phone.
  const noise = s.powerDbm === null
    ? `No classical light: the system's own ${fmtNoise(s.xi0)} SNU`
    : `${narrow ? `${fmtDbm(s.powerDbm)}: ` : ""}Raman ${fmtNoise(s.forward + s.backward)} SNU, total ${fmtNoise(s.total)}`;
  const readout = narrow ? [noise, `${fmtRate(s.rate)}.`] : [`${noise}; ${fmtRate(s.rate)}.`];

  return (
    <svg id={RAMAN_SVG_ID} viewBox={`0 0 ${v.W} ${v.H}`} width="100%" role="img" aria-label={label}
         data-layout={narrow ? "narrow" : "wide"} data-cursor={cursor}
         style={{ display: "block", background: colors.panelDark, borderRadius: 8, maxWidth: narrow ? 460 : undefined,
                  margin: narrow ? "0 auto" : undefined }}>
      <text x={v.W / 2} y={20} textAnchor="middle" fontSize={v.small} fontWeight={600} fill={colors.warn}>
        A simulation in your browser, not a measurement
      </text>
      <text x={v.W / 2} y={38} textAnchor="middle" fontSize={v.font} fontWeight={700} fill={colors.textPri}>
        {narrow ? `Raman noise over ${lengthKm} km` : title}
      </text>

      {/* Alice and Bob, and the fibre between them, with its kilometres. */}
      {narrow ? (
        <>
          <CvQkdIcon kind="person" x={v.left} y={v.fibreY - 82} size={14} />
          <text x={v.left + 20} y={v.fibreY - 52} fontSize={v.font} fontWeight={600} fill={colors.textPri}>Alice</text>
          <CvQkdIcon kind="person" x={v.right - 14} y={v.fibreY - 82} size={14} />
          <text x={v.right} y={v.fibreY - 52} textAnchor="end" fontSize={v.font} fontWeight={600} fill={colors.textPri}>Bob</text>
        </>
      ) : (
        <>
          <rect x={8} y={v.fibreY - 28} width={96} height={56} rx={6} fill={colors.panelBg} stroke={colors.accent} />
          <CvQkdIcon kind="person" x={14} y={v.fibreY - 20} size={16} />
          <text x={56} y={v.fibreY - 4} textAnchor="middle" fontSize={v.font} fontWeight={600} fill={colors.textPri}>Alice</text>
          <text x={56} y={v.fibreY + 13} textAnchor="middle" fontSize={v.small - 1} fill={colors.textSec}>CV-QKD sender</text>
          <rect x={v.right + 4} y={v.fibreY - 28} width={104} height={56} rx={6} fill={colors.panelBg} stroke={colors.accent} />
          <CvQkdIcon kind="person" x={v.right + 10} y={v.fibreY - 20} size={16} />
          <text x={v.right + 56} y={v.fibreY - 4} textAnchor="middle" fontSize={v.font} fontWeight={600} fill={colors.textPri}>Bob</text>
          <text x={v.right + 56} y={v.fibreY + 13} textAnchor="middle" fontSize={v.small - 1} fill={colors.textSec}>LO picks a mode</text>
        </>
      )}
      <line x1={v.left} y1={v.fibreY} x2={v.right} y2={v.fibreY} stroke={colors.borderLt} strokeWidth={4} strokeLinecap="round" />
      {[0, 0.5, 1].map((f) => (
        <text key={f} x={v.left + f * span} y={v.fibreY + 46} textAnchor={f === 0 ? "start" : f === 1 ? "end" : "middle"}
              fontSize={v.small} fill={colors.textMute}>{`${+(f * lengthKm).toFixed(1)} km`}</text>
      ))}

      {/* The classical channels: with the signal above the fibre, against it below. */}
      <g data-direction="forward">
        <line x1={v.left} y1={v.fibreY - 16} x2={v.right - 8} y2={v.fibreY - 16} stroke={colors.warn}
              strokeWidth={forwardChannels > 0 ? width : 1} strokeDasharray={forwardChannels > 0 && width > 0 ? undefined : "4 4"}
              opacity={forwardChannels > 0 && width > 0 ? 0.9 : 0.35} />
        <path d={`M ${v.right} ${v.fibreY - 16} l -9 -5 v 10 Z`} fill={colors.warn} opacity={forwardChannels > 0 ? 0.9 : 0.35} />
        <text x={v.left} y={v.fibreY - 28} fontSize={v.small} fill={colors.textSec}>
          {forwardChannels > 0 ? `${plural(forwardChannels)} with the signal, ${power}` : `no classical channel with the signal`}
        </text>
      </g>
      <g data-direction="backward">
        <line x1={v.left + 8} y1={v.fibreY + 16} x2={v.right} y2={v.fibreY + 16} stroke={colors.vpn}
              strokeWidth={backwardChannels > 0 ? width : 1} strokeDasharray={backwardChannels > 0 && width > 0 ? undefined : "4 4"}
              opacity={backwardChannels > 0 && width > 0 ? 0.9 : 0.35} />
        <path d={`M ${v.left} ${v.fibreY + 16} l 9 -5 v 10 Z`} fill={colors.vpn} opacity={backwardChannels > 0 ? 0.9 : 0.35} />
        <text x={v.left} y={v.fibreY + 31} fontSize={v.small} fill={colors.textSec}>
          {backwardChannels > 0 ? `${plural(backwardChannels)} against it, ${power}` : "no classical channel against it"}
        </text>
      </g>

      {/* The Raman noise in the quantum channel's mode, by where it comes from. */}
      {fDots.map((u, i) => (
        <circle key={`f${i}`} data-moves="noise" data-lit={i < fLit} cx={v.left + u * span} cy={v.fibreY - 5 + ((i * 7) % 5) - 2}
                r={narrow ? 2.6 : 2.2} fill={colors.warn}
                style={{ opacity: i < fLit ? 1 : 0, transition: motion("opacity 320ms ease-out") }} />
      ))}
      {bDots.map((u, i) => (
        <circle key={`b${i}`} data-moves="noise" data-lit={i < bLit} cx={v.left + u * span} cy={v.fibreY + 5 + ((i * 3) % 5) - 2}
                r={narrow ? 2.6 : 2.2} fill={colors.vpn}
                style={{ opacity: i < bLit ? 1 : 0, transition: motion("opacity 320ms ease-out") }} />
      ))}

      {/* The gauge: the excess noise at the channel input, and where the key ends. */}
      <text x={v.left} y={gy - 12} fontSize={v.small} fill={colors.textSec}>Excess noise at the channel input (SNU)</text>
      <rect x={v.left} y={gy} width={span} height={16} rx={3} fill={colors.panelBg} stroke={colors.border} />
      {([[v.left, w0, colors.textMute], [v.left + w0, wf, colors.warn], [v.left + w0 + wf, wb, colors.vpn]] as const).map(([from, w, fill]) => (
        // A unit-wide bar stretched and moved by a CSS transform, so that a change of step can
        // glide. The transform's box and origin are the viewBox's and its corner, as an SVG
        // element's are by default, said here so the bar keeps growing from its left end.
        <rect key={fill} data-moves="gauge" x={0} y={gy + 2} width={1} height={12} fill={fill}
              style={{ transform: `translate(${from}px, 0px) scaleX(${w})`, transformBox: "view-box", transformOrigin: "0px 0px",
                       transition: motion("transform 320ms ease-out") }} />
      ))}
      {nullX !== null && (
        <g>
          <line x1={nullX} y1={gy - 4} x2={nullX} y2={gy + 20} stroke={colors.danger} strokeWidth={2} />
          <text x={nullX} y={gy + 34} textAnchor="middle" fontSize={v.small} fill={colors.danger}>
            {`key ends at ${fmtNoise(s.nullKey!)}`}
          </text>
        </g>
      )}
      <g fontSize={v.small} fill={colors.textSec}>
        <rect x={v.left} y={gy + 44} width={10} height={10} fill={colors.textMute} />
        <text x={v.left + 14} y={gy + 53}>the system's own</text>
        <rect x={v.left + (narrow ? 118 : 130)} y={gy + 44} width={10} height={10} fill={colors.warn} />
        <text x={v.left + (narrow ? 132 : 144)} y={gy + 53}>Raman, with</text>
        <rect x={v.left + (narrow ? 210 : 240)} y={gy + 44} width={10} height={10} fill={colors.vpn} />
        <text x={v.left + (narrow ? 224 : 254)} y={gy + 53}>Raman, against</text>
      </g>

      {/* Last in the figure, so what changes with the step is also where the figure ends. */}
      {readout.map((line, k) => (
        <text key={k} x={v.left} y={v.H - 12 - (readout.length - 1 - k) * 18} fontSize={v.font} fontWeight={600}
              fill={over ? colors.danger : colors.textPri}>{line}</text>
      ))}
    </svg>
  );
}
