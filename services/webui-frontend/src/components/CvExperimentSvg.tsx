import { useMemo } from "react";
import { DetectorIcon, T, Way } from "./archParts";
import { colors } from "../lib/commonStyles";
import { beats, JAIN, snrFromNumbers, snrSpread, spectrum, type CvExperiment } from "../lib/sim/cvExperiment";
import { linkIsLit, PLOT, SETUP_FRAMES, SETUP_LINKS, SETUP_PARTS, type SetupPart } from "../lib/sim/cvExperimentLayout";

export const CV_EXPERIMENT_SVG_ID = "cv-experiment-svg";
const W = 900, H = 640, ELECTRICAL = "#c79bff";
const points = (ps: readonly (readonly [number, number])[]) => ps.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join("");

/** A power spectrum in its frame, with what stands where. */
function Spectrum({ part, data, to, floor, top, bar, barAt, title, colour, marks }: { bar: number; barAt: number; part: SetupPart; data: { mhz: number; dB: number }[]; to: number; floor: number; top: number; title: string; colour: string; marks: readonly (readonly [mhz: number, label: string, y: number])[] }) {
  const x0 = part.x - PLOT.w / 2 + 14, y0 = part.y + PLOT.h / 2 - 34, w = PLOT.w - 28, h = PLOT.h - 62;
  const x = (mhz: number) => x0 + (mhz / to) * w, y = (dB: number) => y0 - ((Math.max(floor, Math.min(top, dB)) - floor) / (top - floor)) * h;
  return (
    <g>
      <rect x={part.x - PLOT.w / 2} y={part.y - PLOT.h / 2} width={PLOT.w} height={PLOT.h} rx={6} fill={colors.panelBg} stroke={colors.borderLt} />
      <T x={part.x} y={part.y - PLOT.h / 2 + 15} size={12} colour={colors.textPri}>{title}</T>
      <path d={`M${x0} ${y0}H${x0 + w}`} stroke={colors.textMute} />
      {[0, 100, 200, 300, 400, 500].filter((f) => f <= to).map((f) => <g key={f}><path d={`M${x(f)} ${y0}v4`} stroke={colors.textMute} /><T x={x(f)} y={y0 + 16} size={11}>{String(f)}</T></g>)}
      <T x={part.x} y={y0 + 29} size={11}>Frequency (MHz)</T>
      <path data-curve={part.name} d={points(data.filter((p) => p.mhz <= to).map((p) => [x(p.mhz), y(p.dB)] as const))} fill="none" stroke={colour} strokeWidth={1.3} />
      <path d={`M${x(barAt)} ${y(top - 2)}V${y(top - 2 - bar)}m-3 0h6m-6 ${y(top - 2) - y(top - 2 - bar)}h6`} stroke={colors.textSec} fill="none" /><T x={x(barAt) + 22} y={(y(top - 2) + y(top - 2 - bar)) / 2 + 4} size={11}>{`${bar} dB`}</T>
      {marks.map(([mhz, label, up]) => <T key={label} x={x(mhz)} y={y0 - up} size={11} colour={colors.textPri}>{label}</T>)}
    </g>
  );
}

export function Part({ p, on }: { p: SetupPart; on: boolean }) {
  const stroke = on ? colors.textPri : colors.accent, { x, y, w, h } = p;
  if (p.kind === "detector") return <DetectorIcon x={x} y={y} turn={p.node === "Tx" ? -90 : 0} on={on} />;
  if (p.kind === "minus") return <><circle cx={x} cy={y} r={10} fill={colors.panelBg} stroke={stroke} strokeWidth={1.8} /><path d={`M${x - 5} ${y}H${x + 5}`} stroke={colors.textPri} strokeWidth={2} /></>;
  if (p.kind === "splitter") return <><rect x={x - w / 2} y={y - h / 2} width={w} height={h} fill={on ? colors.textPri : colors.textSec} /><T x={x} y={y + (p.node === "QRNG" ? 20 : 21)} size={11}>{p.name}</T></>;
  if (p.kind === "polarization") return <>{[-13, 0, 13].map((d) => <circle key={d} cx={x + d} cy={y - 6} r={6} fill={colors.panelBg} stroke={stroke} strokeWidth={1.6} />)}<T x={x} y={y + 18} size={11}>PC</T></>;
  if (p.kind === "fibre") return <><g data-mark="fibre" fill="none" stroke={on ? colors.accent : colors.borderLt} strokeWidth={2}>{[-16, -8, 0, 8, 16].map((d) => <ellipse key={d} cx={x + d} cy={y + 4} rx={13} ry={22} />)}</g><T x={x} y={y + 44} size={12}>20 km of fibre</T></>;
  if (p.kind === "clock") return <><circle cx={x} cy={y} r={15} fill={colors.panelBg} stroke={stroke} strokeWidth={1.8} /><path d={`M${x} ${y - 9}V${y}L${x + 6} ${y + 4}`} fill="none" stroke={stroke} strokeWidth={1.8} /></>;
  if (p.kind === "computer") return (
    <><rect x={x - 38} y={y - 37} width={76} height={50} rx={5} fill={colors.panelBg} stroke={stroke} strokeWidth={1.8} /><path d={`M${x - 46} ${y + 34}H${x + 46}L${x + 38} ${y + 18}H${x - 38}Z`} fill={colors.panelBg} stroke={stroke} strokeWidth={1.8} />
      <T x={x} y={y - 8} size={12} colour={colors.textPri}>computer</T></>
  );
  return (
    <><rect x={x - w / 2} y={y - h / 2} width={w} height={h} rx={5} fill={colors.panelBg} stroke={stroke} strokeWidth={1.6} />
      {p.kind === "laser" && <path d={`M${x - w / 2 + 6} ${y + h / 2 - 7}H${x + w / 2 - 6}`} stroke="#e25555" strokeWidth={4} />}
      <T x={x} y={y + (p.kind === "laser" ? 2 : 4)} size={12} colour={colors.textPri}>{p.name}</T></>
  );
}

/** Fig. 2 of Jain et al. with the signals of one computed run in it, and under it the waveform and the symbols on both sides. */
export default function CvExperimentSvg({ run, lights, playing }: { run: CvExperiment; lights: readonly string[]; playing: boolean }) {
  const [awg, adc] = useMemo(() => [spectrum(run.awg), spectrum({ re: run.adc })], [run]);
  const lit = SETUP_LINKS.filter((l) => linkIsLit(l, lights)), touches = (p: SetupPart) => lit.some((l) => [l.ps[0], l.ps[l.ps.length - 1]].some(([x, y]) => Math.abs(x - p.x) <= p.w / 2 + 4 && Math.abs(y - p.y) <= p.h / 2 + 6));
  const at = beats(), adcTop = Math.max(...adc.map((p) => p.dB)), adcFloor = Math.min(...adc.filter((p) => p.mhz > 5 && p.mhz < 400).map((p) => p.dB)) - 1, awgTop = Math.max(...awg.map((p) => p.dB));
  const place = (name: string, node: string) => SETUP_PARTS.find((p) => p.name === name && p.node === node)!;
  // The waveform RF1 while its first 20 symbols pass, after the filter has filled.
  const from = 100, shown = 200, rf = run.awg.re.subarray(from, from + shown), peak = Math.max(...rf.map(Math.abs));
  const wx = (i: number) => 60 + (i / shown) * 420, wy = (v: number) => 505 - (v / peak) * 62;
  // Up to 600 symbols: what was sent against what was read, one quadrature.
  const some = Array.from({ length: Math.min(600, run.sent.re.length) }, (_, k) => [run.sent.re[k], run.received.re[k]] as const), sx = (v: number) => 715 + (v / 3.6) * 95, sy = (v: number) => 505 - (v / 3.6) * 80, slope = Math.sqrt(JAIN.eta * JAIN.tau);
  return (
    <svg id={CV_EXPERIMENT_SVG_ID} viewBox={`0 -22 ${W} ${H + 22}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label="The set-up of a published CV-QKD experiment, with computed spectra at its transmitter and its receiver, the transmitted waveform, and the symbols sent against the symbols read">
      <T x={W / 2} y={-5} size={15} bold colour={colors.warn}>The set-up of Jain et al., Nat. Commun. 13, 4740 (2022); its signals are computed here, not measured</T>
      {SETUP_FRAMES.map((f) => <g key={f.label} data-frame={f.label}><rect x={f.x} y={f.y} width={f.w} height={f.h} fill="none" stroke={colors.success} strokeWidth={1.2} strokeDasharray="4 4" /><T x={f.label === "QRNG" ? f.x + 26 : f.x + 62} y={f.y - 7} size={13} colour={colors.textPri} bold>{f.label}</T></g>)}
      {SETUP_LINKS.map((l, i) => { const on = lit.includes(l); return <g key={i} data-link={l.name} data-lit={on || undefined}><Way ps={l.ps} colour={l.electrical ? ELECTRICAL : colors.accent} dash={l.electrical ? "5 3" : undefined} on={on} moving={playing} heads={l.heads} /></g>; })}
      <T x={92} y={168} size={11}>RF1</T><T x={140} y={168} size={11}>RF2</T>
      <g data-mark="LO"><T x={354} y={312} size={11}>LO</T></g><g data-mark="vacuum"><T x={354} y={348} size={11}>|0⟩</T></g>
      {([["Clk in", 344, 61], ["Clk in", 560, 61], ["Trig out", 350, 391], ["Trig in", 556, 391]] as const).map(([name, x, y]) => <g key={`${name}${x}`} data-mark={name}><T x={x} y={y} size={11}>{name}</T></g>)}
      {SETUP_PARTS.map((p, i) => (
        <g key={i} data-part={p.name} data-node={p.node} data-at={`${p.x},${p.y}`} data-size={`${p.w},${p.h}`}>
          {p.name === "AWG" ? <Spectrum part={p} data={awg} to={500} floor={awgTop - 85} top={awgTop + 8} bar={20} barAt={420} title="Waveform generator (AWG), computed" colour="#f0a020" marks={[[JAIN.pilot + 30, "pilot", 92], [JAIN.band, "symbols", 88]]} />
            : p.name === "ADC" ? <Spectrum part={p} data={adc} to={400} floor={adcFloor} top={adcTop + 3} bar={10} barAt={15} title="At the digitizer (ADC), computed" colour="#7fb2ff" marks={[[at.band, "symbols", 40], [at.pilot - 26, "pilot", 92], [at.carrier + 20, "beat", 62]]} />
              : <Part p={p} on={touches(p)} />}
        </g>
      ))}
      <g data-plot="waveform">
        <rect x={16} y={410} width={510} height={214} rx={6} fill={colors.panelBg} stroke={colors.borderLt} /><T x={271} y={428} size={12} colour={colors.textPri}>RF1 on its way to the modulator: 20 symbols, one each 10 ns, and the pilot</T>
        <path d={`M60 505H480`} stroke={colors.textMute} /><path d={points([...rf].map((v, i) => [wx(i), wy(v)] as const))} fill="none" stroke="#f0a020" strokeWidth={1.4} />
        {[0, 50, 100, 150, 200].map((t) => <g key={t}><path d={`M${wx(t)} 575v4`} stroke={colors.textMute} /><T x={wx(t)} y={592} size={11}>{String(t)}</T></g>)}<path d="M60 575H480" stroke={colors.textMute} /><T x={271} y={610} size={11}>Time (ns)</T>
      </g>
      <g data-plot="symbols">
        <rect x={546} y={410} width={338} height={214} rx={6} fill={colors.panelBg} stroke={colors.borderLt} /><T x={715} y={428} size={12} colour={colors.textPri}>{`One quadrature of ${some.length} symbols: read against sent`}</T>
        <path d="M620 505H810M715 438V585" stroke={colors.borderLt} />
        <g fill="#7fb2ff" opacity={0.75}>{some.map(([a, b], i) => <circle key={i} cx={sx(a).toFixed(1)} cy={sy(b).toFixed(1)} r={1.5} />)}</g>
        <path d={`M${sx(-3)} ${sy(-3 * slope)}L${sx(3)} ${sy(3 * slope)}`} stroke={colors.success} strokeWidth={1.6} />
        <T x={715} y={598} size={11}>Line: the loss alone</T><T x={715} y={614} size={11}>{`Signal to noise ${run.snr.toFixed(3)}, expected ${snrFromNumbers().toFixed(3)} ± ${snrSpread(run.sent.re.length).toFixed(3)}.`}</T>
      </g>
    </svg>
  );
}
