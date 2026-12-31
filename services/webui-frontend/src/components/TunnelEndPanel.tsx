import { useMemo, useState } from "react";
import { T } from "./archParts";
import ExportToolbar from "./ExportToolbar";
import FlowFigureSvg from "./FlowFigureSvg";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { replayLog } from "../lib/replay/replay";
import { colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import { COVERS, PAIR_NAMES, seen, stopped, TUNNEL_END, tunnelEndFigure, tunnelEndSteps, WHENS, type Cover, type EndStep, type Pair, type Pinged } from "../lib/vpn/tunnelEnd";

export const TUNNEL_END_SVG_ID = "tunnel-end-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const;
const link = { color: colors.accent } as const;

export function TunnelEndFigure({ cover, step, playing }: { cover: Cover; step: EndStep | null; playing: boolean }) {
  const light = step?.lights?.at(-1), over = ["expired", "clear", "stopped"].includes(light ?? ""), end = seen(cover, "after the lifetime"), who = step?.from ?? "alice";
  const clear = light === "clear" ? { from: who, answered: end[who].answers > 0 } : null, keys = over ? "deleted" : "keys in use";
  const policy = (side: 0 | 1) => (!over ? "the tunnel's" : !end.policies[side] ? "none left" : cover === "trap" ? "the trap" : "drop");
  // Where a packet is stopped: at its sender, or, sent in clear to a gateway that has a policy, on arrival.
  const at = light === "stopped" ? who : clear && !clear.answered ? (who === "bob" ? "alice" : "bob") : null;
  const cross = at === "alice" ? (light === "stopped" ? [274, 124] : [196, 166]) : light === "stopped" ? [586, 124] : [664, 166];
  return (
    <FlowFigureSvg id={TUNNEL_END_SVG_ID} figure={tunnelEndFigure(over, clear)} lights={step?.lights ?? []} playing={playing}
                   lines={{ "Alice:kernel's policies": policy(0), "Bob:kernel's policies": policy(1), "Alice:ESP": keys, "Bob:ESP": keys }}
                   caption="What a measured pair of gateways did; not the running stack"
                   label={`Two gateways and the cable between them. ${step ? `${step.label}. ${step.text}` : "Nothing has happened yet."}`}
                   over={at && <g data-mark={`stopped at ${at}`}><path d={`M${cross[0] - 10} ${cross[1] - 10}l20 20m0 -20l-20 20`} stroke={colors.danger} strokeWidth={4} /><T x={cross[0] + (at === "alice" ? 62 : -62)} y={cross[1] + 5} size={12.5} bold colour={colors.danger}>{light === "stopped" ? "not sent" : "thrown away"}</T></g>} />
  );
}

/** `/vpn`: what becomes of the traffic when a tunnel's keys cannot be renewed (checklist row 4.7.15). */
export default function TunnelEndPanel() {
  const [cover, setCover] = useState<Cover>("nothing");
  const steps = useMemo(() => tunnelEndSteps(cover), [cover]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const pairs = Object.keys(PAIR_NAMES) as Pair[];
  const row = (p: Pair, when: string, seconds: number | string, who: "alice" | "bob", x: Pinged, policies: number[]) => ({ covers_the_traffic: PAIR_NAMES[p], when, seconds, pings_from: who, encrypted: x.encrypted, in_clear: x.clear, pings_answered: x.answers, policies_alice: policies[0], policies_bob: policies[1] });
  const rows = () => pairs.flatMap((p) => [...WHENS.flatMap((w) => (["alice", "bob"] as const).map((who) => row(p, w, TUNNEL_END.at_s[w], who, seen(p, w)[who], seen(p, w).policies))),
    row(p, "charon stopped on Alice's side", "", "alice", stopped(p), TUNNEL_END.pairs[p]["charon stopped"].policies)]);
  const said = (p: Pinged) => (p.encrypted ? "encrypted" : p.clear ? `${p.clear} packets in clear, ${p.answers ? "answered" : "no answer"}` : "nothing sent");
  const cell = { padding: "4px 8px", borderBottom: `1px solid ${colors.border}`, textAlign: "left", verticalAlign: "top" } as const;
  return (
    <Panel title="When a tunnel cannot be renewed" style={{ marginTop: 16 }}>
      <p style={text}>
        A recording of two strongSwan {TUNNEL_END.strongswan} gateways of the IPsec lane&apos;s image, made on {TUNNEL_END.measured}. One of them was moved to ML-KEM completely, the other only in IKE.
        Such a pair connects and works. What happens when its keys run out does not depend on ML-KEM any more, but on what covers the traffic while there is no tunnel.
      </p>
      <label style={{ ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>Without a tunnel the traffic is covered by
        <select value={cover} onChange={(e) => setCover(e.target.value as Cover)} style={{ minWidth: 0, maxWidth: "100%" }}>{(Object.keys(COVERS) as Cover[]).map((c) => <option key={c} value={c}>{COVERS[c]}</option>)}</select></label>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the tunnel's end" />
      <ScrollRegion aria-label="The tunnel's end, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX }}><TunnelEndFigure cover={cover} step={state.cursor < 0 ? null : steps[state.cursor]} playing={state.playing} /></div>
      </ScrollRegion>
      <ScrollRegion aria-label="What every pair did">
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textPri, margin: "10px 0" }}>
          <caption style={{ ...text, textAlign: "left", margin: 0 }}>Two pings each way: what the two gateways put on the cable for them</caption>
          <thead><tr>{["Covers the traffic without a tunnel", "Before the lifetime is over", "After it, Alice pings Bob", "After it, Bob pings Alice", "Alice pings Bob, charon stopped on her side"].map((h) => <th key={h} scope="col" style={cell}>{h}</th>)}</tr></thead>
          <tbody>{pairs.map((p) => { const [a, b, z] = WHENS.map((w) => seen(p, w)); return (
            <tr key={p} data-pair={p}><th scope="row" style={{ ...cell, fontWeight: 400 }}>{PAIR_NAMES[p]}</th>
              <td style={cell}>{[...new Set([a.alice, a.bob, b.alice, b.bob].map(said))].join("; ")}</td>
              {[z.alice, z.bob, stopped(p)].map((x, i) => <td key={i} style={{ ...cell, color: x.clear ? colors.danger : undefined }}>{said(x)}</td>)}</tr>); })}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>A policy covers what its own gateway sends, so both need one. With one on Alice&apos;s side alone every ping fails and Bob&apos;s packets are on the cable all the same: a ping without an answer does not show that nothing leaves.</li>
        <li>All of these policies are charon&apos;s, and it takes them away when it is stopped. While it is down on one gateway, as in a restart, that gateway&apos;s traffic leaves in clear in every row, the healthy one too. What covers that time lies outside
          charon: a firewall rule, or the kernel&apos;s own default (<code>ip xfrm policy setdefault out block</code>). Neither was measured here.</li>
        <li>The lifetimes were {TUNNEL_END.rekey_s} s and {TUNNEL_END.life_s} s; by default they are about an hour and 66 minutes, so an upgrade of one end can pass its tests on the day. One can force the first rekeying to see the disagreement:{" "}
          <code>swanctl --rekey --child</code>, then <code>--list-sas</code>, because the first command reports success before the answer is there.</li>
        <li>strongSwan&apos;s manual says both: <a href="https://docs.strongswan.org/docs/latest/config/rekeying.html" target="_blank" rel="noreferrer" style={link}>that the disagreement shows at the first rekeying</a>, and{" "}
          <a href="https://docs.strongswan.org/docs/latest/howtos/securityRecommendations.html#_tunnel_shunting" target="_blank" rel="noreferrer" style={link}>how to keep traffic without a tunnel from leaving</a>. The pair of settings is that of the{" "}
          <a href="https://github.com/pkic/cbom/tree/main/drafts/strongswan-lifecycle" target="_blank" rel="noreferrer" style={link}>strongSwan example of the PKI Consortium&apos;s CBOM working group</a>, which measured it with a user-space ESP; here it is the kernel&apos;s.</li>
        <li>The IPsec lane on this page has a drop policy on both nodes.</li>
      </ul>
      <ExportToolbar name="vpn-tunnel-end" logProvider={() => replayLog("the tunnel's end", steps, state)} pngTargetSelector={`#${TUNNEL_END_SVG_ID}`} csvProvider={rows} jsonProvider={() => ({ shown: cover, ...TUNNEL_END })} />
    </Panel>
  );
}
