import FlowFigureSvg from "./FlowFigureSvg";
import { KeyIcon, T } from "./archParts";
import type { Topo } from "../api";
import { colors } from "../lib/commonStyles";
import { SITE_FLOW } from "../lib/figures/flowFigures";

/** Which part of the figure each node of `/api/topology` is. */
export const PART_OF: Readonly<Record<string, string>> = { alice: "Site A:SAE A", bob: "Site B:SAE B", "kme-a": "Site A:KME A", "kme-b": "Site B:KME B" };
/** The figure always has its four boxes, so an answer without one of their nodes must not be drawn on it. */
export const missingFrom = (topo: Topo) => Object.keys(PART_OF).filter((id) => !topo.nodes.some((n) => n.id === id));
const CLOUD = "c-10 0 -14 -12 -4 -16c0 -14 20 -18 26 -8c8 -10 28 -6 28 6c14 0 14 18 2 20z";
const store = (x: number) => (
  <g data-mark="key store" transform={`translate(${x} 386)`} stroke={colors.warn} strokeWidth={1.6} fill={colors.panelBg}>
    <path d="M-20 -14V12A20 6 0 0 0 20 12V-14" /><ellipse cy={-14} rx={20} ry={6} /><KeyIcon x={0} y={4} colour={colors.warn} gap={false} />
  </g>
);

/** The running stack on ETSI GS QKD 014's Fig. 2: what stands in it is what `/api/topology` answered. */
export default function SiteFigure({ id, topo, lights, playing }: { id: string; topo: Topo; lights: readonly string[]; playing: boolean }) {
  const lines = Object.fromEntries(topo.nodes.flatMap((n) => (PART_OF[n.id] ? [[PART_OF[n.id], n.label]] : [])));
  const between = (a: string, b: string) => topo.edges.filter((e) => [e.source, e.target].sort().join() === [a, b].sort().join()).map((e) => e.label);
  const [tunnels, sync] = [between("alice", "bob"), between("kme-a", "kme-b")];
  return (
    <FlowFigureSvg id={id} figure={SITE_FLOW} lights={lights} playing={playing} lines={lines} caption="The steps are the standard's, replayed here, not observed" over={<>{store(268)}{store(852)}</>} label={`The running stack: at each site an application above its key management entity, and the calls that bring one key to both. ${topo.nodes.map((n) => n.label).join("; ")}. Between the applications: ${tunnels.join("; ")}. Between the entities: ${sync.join("; ")}.`}>
      {([["SAE", 118], ["KME", 352]] as const).map(([k, y]) => <path key={k} data-mark="network" d={`M426 ${y + 12}${CLOUD}`} fill={colors.panelBg} stroke={colors.borderLt} strokeWidth={1.6} />)}
      {tunnels.map((t, i) => <T key={t} x={450} y={156 + 16 * i} size={11.5}>{t}</T>)}{sync.map((t) => <T key={t} x={450} y={394} size={11.5}>{t}</T>)}
      <T x={450} y={62} size={12} colour={colors.textPri}>2. key_ID notification (UDP)</T>
      {([["1. Get key", "enc_keys", 158], ["3. Get key with", "key IDs: dec_keys", 742]] as const).map(([a, b, x]) => <g key={a}><T x={x + 86} y={226} size={12} colour={colors.textPri}>{a}</T><T x={x + 86} y={242} size={12}>{b}</T>
        <T x={x - 88} y={218} size={12}>key and</T><T x={x - 88} y={234} size={12}>its key_ID</T><KeyIcon x={x - 88} y={256} colour={colors.warn} gap={false} /></g>)}
    </FlowFigureSvg>
  );
}
