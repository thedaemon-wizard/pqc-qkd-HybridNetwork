import { useMemo, useState } from "react";
import { KeyIcon, LockIcon, T, Way, type Heads, type P } from "./archParts";
import Button from "./Button";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { cell, colors } from "../lib/commonStyles";
import { randomBytes, toHex } from "../lib/sim/crypto";
import { layeredRelay, RELAY_STEPS, type LayeredRelay } from "../lib/sim/protocolLab/layeredRelay";

/**
 * /protocol-lab's "One key through the layers": ITU-T Y.3800 (10/2019), Fig. 3, with its three trusted nodes, its layers and its two
 * managers, and one relayed key played through it with real bytes (lib/sim/protocolLab/layeredRelay.ts). The drawing is held to
 * the figure by lib/figures/figuresAreLikeTheirSources.test.ts; checklist row 4.4c.47. Nothing is fetched.
 */
const W = 930, H = 430, A = 200, B = 440, C = 680, SIDE = 870;
export const QKDN_RELAY_SVG_ID = "qkdn-relay-svg";
const Y = { app: 58, demarcation: 104, control: 146, km: 226, module: 320 } as const;
const KEY = { AB: "#2fb3b8", BC: "#8bd450", ONE: "#f2c14e" } as const;
const VALUES: readonly { key: keyof LayeredRelay; name: string; where: string }[] = [
  { key: "kAB", name: "K_AB", where: "both ends of the link A to B: QKD modules, then KMs" }, { key: "kBC", name: "K_BC", where: "both ends of the link B to C: QKD modules, then KMs" },
  { key: "k1", name: "K_1", where: "the KM at A" }, { key: "onAB", name: "K_1 \u2295 K_AB", where: "on the KM link from A to B" },
  { key: "atB", name: "K_1", where: "the KM at B, in the clear" }, { key: "onBC", name: "K_1 \u2295 K_BC", where: "on the KM link from B to C" },
  { key: "atC", name: "K_1", where: "the KM at C" },
];

export function QkdnRelayFigure({ lights, playing }: { lights: readonly string[]; playing: boolean }) {
  const on = (...names: string[]) => names.some((n) => lights.includes(n));
  const box = (name: string, node: string, x: number, y: number, w: number, h: number, colour: string, lines: string[], lit = on(name), dash?: string) => (
    <g key={`${name}-${x}`} data-part={name} data-node={node} data-at={`${x},${y}`} data-size={`${w},${h}`} data-lit={lit || undefined}>
      <rect x={x - w / 2} y={y - h / 2} width={w} height={h} rx={6} fill={colors.panelBg} />
      <rect x={x - w / 2} y={y - h / 2} width={w} height={h} rx={6} fill={colour} fillOpacity={lit ? 0.4 : 0.14} stroke={colour} strokeWidth={lit ? 2.6 : 1.3} strokeDasharray={dash} />
      {lines.map((t, i) => <T key={t} x={x} y={y + 5 + (i - (lines.length - 1) / 2) * 16} size={13} colour={colors.textPri} bold>{t}</T>)}
    </g>
  );
  const link = (name: string, ps: readonly P[], colour: string, lit = on(name), props: { width?: number; dash?: string; heads?: Heads } = {}) => (
    <g key={`${name}-${ps[0]}`} data-link={name} data-lit={lit || undefined}><Way ps={ps} colour={colour} on={lit} moving={playing} width={2.2} {...props} /></g>
  );
  const keyMark = (name: string, x: number, y: number, colour: string) => <g data-mark={name}><KeyIcon gap={false} x={x} y={y} colour={colour} /><T x={x + 30} y={y + 5} size={12} colour={colour}>{name}</T></g>;
  /** Between a manager, or the controller, and what it manages. */
  const both = (name: string, ...ps: P[]) => link(name, ps, colors.textPri, undefined, { heads: "both" });
  const bands = [["Service", Y.app, 60, colors.textSec], ["QKDN control", Y.control, 52, colors.textSec], ["Key management", Y.km, 56, colors.success], ["Quantum", Y.module, 56, colors.accent]] as const;
  return (
    <svg id={QKDN_RELAY_SVG_ID} viewBox={`0 -22 ${W} ${H + 22}`} width="100%" style={{ display: "block", maxWidth: 1000 }} role="img"
         aria-label="The layers of a QKD network with three trusted nodes, after ITU-T Y.3800, Fig. 3: applications, controllers, key managers and QKD modules, with a network manager and a QKDN manager beside them. The steps are read out above.">
      <T x={W / 2} y={-5} size={15} bold colour={colors.warn}>A simulation in your browser: random bytes as keys, nothing is sent</T>
      {bands.map(([name, y, h, colour]) => (
        <g key={name} data-band={name}>
          <rect x={114} y={y - h / 2} width={660} height={h} rx={8} fill="none" stroke={colour} strokeWidth={1.2} opacity={0.8} />
          <text x={6} y={y - 2} fontSize={12} fontWeight={600} fill={colour}>{name}</text><text x={6} y={y + 14} fontSize={12} fontWeight={600} fill={colour}>layer</text>
        </g>
      ))}
      {([["A", 130, 140], ["B", 312, 256], ["C", 610, 140]] as const).map(([n, x, w]) => (
        <g key={n} data-frame={n}>
          <rect x={x} y={Y.control - 34} width={w} height={270} fill="none" stroke={colors.borderLt} strokeWidth={1.3} />
          <T x={x + w / 2} y={404} size={13} colour={colors.textPri} bold>{`QKD node ${n}`}</T><T x={x + w / 2} y={421} size={12}>{`(trusted node ${n})`}</T>
        </g>
      ))}
      <line data-mark="security demarcation" x1={118} x2={774} y1={Y.demarcation} y2={Y.demarcation} stroke={colors.danger} strokeWidth={1.6} strokeDasharray="7 5" />
      <T x={B} y={Y.demarcation - 4} size={12} colour={colors.danger}>security demarcation</T>

      {link("Application link", [[A + 52, Y.app], [C - 52, Y.app]], KEY.ONE, undefined, { width: 5, heads: "both" })}
      {link("KM link A-B", [[A + 48, Y.km], [B - 78, Y.km]], colors.success, undefined, { width: 5, heads: "both" })}
      {link("KM link B-C", [[B + 78, Y.km], [C - 48, Y.km]], colors.success, undefined, { width: 5, heads: "both" })}
      {link("QKD link", [[A + 50, Y.module], [B - 112, Y.module]], KEY.AB, undefined, { width: 4, dash: "3 4", heads: "both" })}
      {link("QKD link", [[B + 112, Y.module], [C - 50, Y.module]], KEY.BC, undefined, { width: 4, dash: "3 4", heads: "both" })}
      {([[A, KEY.AB], [B - 62, KEY.AB], [B + 62, KEY.BC], [C, KEY.BC]] as const).map(([x, colour]) => link("QKD module>KM", [[x, Y.module - 22], [x, Y.km + 22]], colour))}
      {[A - 14, C + 14].map((x) => link("KM>Application", [[x, Y.km - 22], [x, Y.app + 22]], KEY.ONE))}
      {both("QKDN controller>KM", [B, Y.control + 22], [B, Y.km - 22])}{both("KM>quantum layer", [B, Y.km + 22], [B, Y.module - 28])}

      {box("Application", "A", A, Y.app, 104, 38, colors.vpn, ["Application"], on("Application link", "KM>Application"))}{box("Application", "C", C, Y.app, 104, 38, colors.vpn, ["Application"], on("Application link", "KM>Application"))}
      {/* Dashed at A and C, as there: a controller in every node is the distributed way (clause 8.2.3). */}
      {box("QKDN controller", "A", A + 34, Y.control, 72, 38, colors.textSec, ["QKDN", "controller"], false, "4 3")}{box("QKDN controller", "B", B, Y.control, 118, 38, colors.textSec, ["QKDN", "controller"], on("QKDN controller>KM"))}
      {box("QKDN controller", "C", C - 34, Y.control, 72, 38, colors.textSec, ["QKDN", "controller"], false, "4 3")}
      {box("KM", "A", A, Y.km, 92, 38, colors.success, ["KM"], on("KM A"))}{box("KM", "B", B, Y.km, 152, 38, colors.success, ["KM"], on("KM B"))}{box("KM", "C", C, Y.km, 92, 38, colors.success, ["KM"], on("KM C"))}
      {[["A", A], ["B", B - 62], ["B", B + 62], ["C", C]].map(([n, x]) => box("QKD module", n as string, x as number, Y.module, 98, 38, colors.accent, ["QKD module"], on("QKD link")))}
      {box("Network manager", "user network", SIDE, Y.app, 104, 60, colors.textSec, ["Network", "manager"])}
      {box("QKDN manager", "QKDN", SIDE, (Y.control + Y.module) / 2, 104, Y.module - Y.control + 56, colors.textSec, ["QKDN", "manager"])}
      {[Y.app, Y.control, Y.km, Y.module].map((y) => <g key={y}>{both("layer>manager", [777, y], [SIDE - 54, y])}</g>)}
      {both("Network manager>QKDN manager", [SIDE, Y.app + 32], [SIDE, Y.control - 30])}

      {keyMark("K_AB", A + 16, 273, KEY.AB)}{keyMark("K_AB", B - 112, 273, KEY.AB)}{keyMark("K_BC", B + 78, 273, KEY.BC)}{keyMark("K_BC", C - 56, 273, KEY.BC)}
      {keyMark("K_1", A + 10, 91, KEY.ONE)}{keyMark("K_1", C - 42, 91, KEY.ONE)}
      {on("Application link") && <LockIcon x={B} y={Y.app} colour={KEY.ONE} on />}
    </svg>
  );
}

export default function QkdnRelaySection() {
  const [run, setRun] = useState(() => layeredRelay(randomBytes));
  // A new array for new keys: useReplay then shows the new run whole and stops, as the other replays do.
  const steps = useMemo(() => (run ? [...RELAY_STEPS] : []), [run]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const step = RELAY_STEPS[state.cursor];
  const known = new Set(RELAY_STEPS.slice(0, state.cursor + 1).flatMap((s) => s.shows));
  const rows = () => VALUES.map((v) => ({ value: v.name, where: v.where, hex: known.has(v.key) ? toHex(run[v.key]) : "not there yet", step_shown: `${state.cursor + 1} of ${steps.length}` }));
  return (
    <Panel title="One key through the layers of a QKD network (a simulation in your browser)" style={{ marginBottom: 12 }}>
      <p style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" }}>
        The figure is drawn after ITU-T Y.3800 (10/2019), Fig. 3: three trusted nodes, the layers of the QKD network under the
        user network&apos;s service layer, and the two managers beside them. The key K_1 for the two applications is drawn at node A and
        relayed over node B under each link&apos;s key as a one-time pad, case 2 of the note in its clause 8.2.2; in case 1 K_1 is K_AB
        itself. Each key is {run.k1.length} random bytes made here. The dashed controllers are for a network with one in every
        node. Not modelled: the tags that authenticate the messages, and any rate or time.
      </p>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "flex-start" }}>
        <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the relay" />
        <Button size="sm" variant="secondary" onClick={() => setRun(layeredRelay(randomBytes))}>Draw new keys</Button>
      </div>
      <ScrollRegion aria-label="The layers of the QKD network">
        <div style={{ minWidth: 720 }}><QkdnRelayFigure lights={step?.lights ?? []} playing={state.playing} /></div>
      </ScrollRegion>
      <ScrollRegion aria-label="The values of the relay">
        <table style={{ borderCollapse: "collapse", fontSize: 12, marginTop: 6 }}>
          <thead><tr>{["Value", "Where", "Bytes (hex)"].map((h) => <th key={h} scope="col" style={{ ...cell, textAlign: "left", color: colors.textPri }}>{h}</th>)}</tr></thead>
          <tbody>
            {VALUES.map((v) => (
              <tr key={v.key} style={step?.shows.includes(v.key) ? { background: colors.panelDark } : undefined}>
                <th scope="row" style={{ ...cell, textAlign: "left", fontWeight: 600 }}>{v.name}</th><td style={cell}>{v.where}</td>
                <td style={{ ...cell, fontFamily: "monospace" }}>{known.has(v.key) ? toHex(run[v.key]) : "not there yet"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <ExportToolbar name="protocol-lab-layers" logProvider={() => replayLog("the relay", steps, state)} pngTargetSelector={`#${QKDN_RELAY_SVG_ID}`} csvProvider={rows}
                     jsonProvider={() => ({ simulation: "one key relayed in the browser over random bytes; nothing is sent", figure: "after ITU-T Y.3800 (10/2019), Fig. 3",
                       values: rows(), steps: steps.map((s) => s.text) })} />
    </Panel>
  );
}
