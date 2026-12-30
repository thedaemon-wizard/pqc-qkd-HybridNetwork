import { useState } from "react";
import { KeyIcon, T } from "./archParts";
import FlowFigureSvg from "./FlowFigureSvg";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import type { FlowLink } from "../lib/figures/flowFigures";
import { DATA_LINKS, USERS_FIGURES, usersSteps } from "../lib/figures/usersFigures";
import { FIGURE_MIN_PX } from "../lib/layout";
import { PORTIONS, REACHES, keysOn, readable, type Events, type Reach } from "../lib/sim/usersOutside";

/**
 * /e2e's "What protects users outside the QKD network?": the three ways of ITU-T Y Suppl. 79, clause 8, to use a QKD key for
 * two users, and what an attacker reads in each. The answers are lib/sim/usersOutside.ts's; checklist row 4.4.29.
 */
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 };
const row = { ...text, display: "flex", gap: 14, alignItems: "center", flexWrap: "wrap" as const, marginBottom: 8 };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const NONE: Events = { mlkem: false, relay: false, gateway: false };
const EVENTS: Record<keyof Events, string> = {
  mlkem: "ML-KEM is broken later, and the traffic was recorded",
  relay: "a relay inside the QKD network is read",
  gateway: "a gateway at its edge is read",
};
export const USERS_SVG_ID = "users-outside-svg";
const BLOCKED = "stays closed", OPEN = "is read";

/** Where the key and the verdict of each portion are written: over its link. */
const LABEL_X: Record<Reach, readonly number[]> = { ends: [500], middle: [226, 500, 774], forwarded: [226, 500, 774] };
const LABEL_Y: Record<Reach, readonly number[]> = { ends: [70], middle: [36, 74, 36], forwarded: [36, 74, 36] };

/** The supplement's figure of a way, with the keys on each stretch and whether it can be read. */
export function UsersFigure({ reach, inner, open, events, lights, playing }: { reach: Reach; inner: boolean; open: readonly boolean[]; events: Events; lights: readonly string[]; playing: boolean }) {
  const keys = keysOn(reach, inner), base = USERS_FIGURES[reach];
  const stateOf = (l: FlowLink) => { const p = PORTIONS.findIndex((_, i) => DATA_LINKS[reach][i].includes(l.name)); return p < 0 ? undefined : open[p] ? "open" as const : "closed" as const; };
  const bad = [...(events.relay ? ["QKD node"] : []), ...(events.gateway && reach !== "ends" ? ["antenna", "recipient", "IKE initiator"] : [])];
  return (
    <FlowFigureSvg id={USERS_SVG_ID} figure={{ ...base, links: base.links.map((l) => ({ ...l, state: stateOf(l) })) }} lights={lights} playing={playing} bad={bad}
                   lines={reach === "ends" ? { "User A:TLS client": "user A", "User B:TLS server": "user B" } : { "User A:IKE responder": "user A", "User B:IKE responder": "user B", "Gateway A:IKE initiator": "gateway", "Gateway B:IKE initiator": "gateway" }}
                   caption="A model: which stretch can be read is worked out from the keys" label={PORTIONS.map((p, i) => `${p}: ${keys[i]}, ${open[i] ? OPEN : BLOCKED}`).join("; ")}
                   over={<>
                     {[390, 610].map((x) => <KeyIcon key={x} x={x} y={262} colour={colors.warn} gap />)}<T x={446} y={266} size={12}>QKD key</T><T x={554} y={266} size={12}>QKD key</T>
                     {reach === "forwarded" && <>{[246, 754].map((x) => <KeyIcon key={x} x={x} y={160} colour={colors.warn} gap />)}{[226, 774].map((x) => <T key={x} x={x} y={190} size={12}>the key, under ML-KEM</T>)}
                       {[104, 896].map((x) => <T key={x} x={x} y={162} size={12}>originator</T>)}{[332, 668].map((x) => <T key={x} x={x} y={216} size={12}>recipient</T>)}</>}
                     {reach !== "ends" && <><T x={46} y={reach === "middle" ? 154 : 90} size={12}>user A</T><T x={954} y={reach === "middle" ? 166 : 78} size={12}>user B</T></>}
                     {LABEL_X[reach].map((x, i) => { const k = reach === "ends" ? 1 : i, y = LABEL_Y[reach][i]; return <g key={x}><T x={x} y={y} size={12} colour={colors.textPri}>{keys[k]}</T><T x={x} y={y + 16} size={12} colour={open[k] ? colors.danger : colors.success}>{open[k] ? OPEN : BLOCKED}</T></g>; })}
                     {events.relay && <T x={620} y={392} size={12} colour={colors.danger}>a relay is read</T>}{events.gateway && reach !== "ends" && <T x={500} y={176} size={12} colour={colors.danger}>a gateway is read</T>}
                     <T x={500} y={434} size={12} colour={colors.qkd}>QKD network, with its relays</T></>}>
      <path data-mark="network" d="M352 392c-44 0 -56 -40 -18 -52c-4 -36 48 -52 78 -32c26 -24 90 -24 114 0c34 -18 92 -6 90 26c44 10 42 52 0 58c-18 24 -66 26 -90 12c-24 14 -72 14 -92 -2c-20 14 -66 12 -82 -10z" fill={colors.panelBg} stroke={colors.qkd} strokeWidth={1.5} />
    </FlowFigureSvg>
  );
}

export default function UsersOutsidePanel() {
  const [reach, setReach] = useState<Reach>("middle");
  const [inner, setInner] = useState(false);
  const [events, setEvents] = useState<Events>({ ...NONE, mlkem: true });
  const open = readable(reach, inner, events), read = open.some(Boolean);
  const steps = usersSteps(reach, inner), { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  return (
    <Panel title="What protects users outside the QKD network? (a model)" style={{ marginTop: 8 }}>
      <p style={{ ...text, marginTop: 0 }}>
        The run above has a QKD device at each site. A phone, a car or a branch office has none, and its data crosses a stretch
        that no QKD key covers. ITU-T Y Suppl. 79 (11/2023), clause 8, describes three ways to use a QKD key in an end-to-end
        service, and the figure is its Figs. 4 to 6, redrawn. Choose one, and what has happened: the page works out from the keys alone which stretch can be read. No
        cryptography runs here. The other cryptography is ML-KEM; the supplement leaves post-quantum algorithms out of its scope. In
        way 2 it has the QKD key alone between the gateways; here ML-KEM is added to it, as this stack does.
      </p>
      <div style={row}>
        <label style={{ display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%", minWidth: 0 }}>
          Way
          <select aria-label="How far the QKD key reaches" value={reach} style={{ maxWidth: "100%", minWidth: 0 }}
                  onChange={(e) => setReach(e.target.value as Reach)}>
            {(Object.keys(REACHES) as Reach[]).map((r) => <option key={r} value={r}>{REACHES[r]}</option>)}
          </select>
        </label>
        <label style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
          <input type="checkbox" checked={inner} onChange={(e) => setInner(e.target.checked)} />
          the two users add an ML-KEM key of their own (TLS from end to end)
        </label>
      </div>
      <div style={row} role="group" aria-label="What has happened">
        {(Object.keys(EVENTS) as (keyof Events)[]).map((k) => (
          <label key={k} style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
            <input type="checkbox" checked={events[k]} onChange={(e) => setEvents({ ...events, [k]: e.target.checked })} />
            {EVENTS[k]}
          </label>
        ))}
      </div>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the way of the key and the data" />
      <ScrollRegion aria-label="The way between the two users">
        <div style={{ minWidth: FIGURE_MIN_PX, maxWidth: 1000 }}><UsersFigure reach={reach} inner={inner} open={open} events={events} lights={steps[state.cursor]?.lights ?? []} playing={state.playing} /></div>
      </ScrollRegion>
      <p role="status" style={{ fontSize: 13, color: read ? colors.danger : colors.success, margin: "6px 0 10px" }}>
        {read
          ? `The data ${OPEN}: ${open.every(Boolean) ? "on the whole way" : PORTIONS.filter((_, i) => open[i]).join(" and ")}.`
          : `The data ${BLOCKED} on the whole way.`}
      </p>
      <ScrollRegion aria-label="Each way against each event">
        <table style={{ borderCollapse: "collapse", fontSize: 12 }}>
          <thead>
            <tr><th scope="col" style={head}>Way</th><th scope="col" style={head}>Own key of the users</th>
              {(Object.keys(EVENTS) as (keyof Events)[]).map((k) => <th key={k} scope="col" style={head}>{EVENTS[k]}</th>)}</tr>
          </thead>
          <tbody>
            {(Object.keys(REACHES) as Reach[]).flatMap((r) => [false, true].map((own) => (
              <tr key={`${r}${own}`} style={r === reach && own === inner ? { background: colors.panelDark } : undefined}>
                <th scope="row" style={{ ...head, fontWeight: 400 }}>{REACHES[r]}</th>
                <td style={cell}>{own ? "yes" : "no"}</td>
                {(Object.keys(EVENTS) as (keyof Events)[]).map((k) => {
                  const bad = readable(r, own, { ...NONE, [k]: true }).some(Boolean);
                  return <td key={k} style={{ ...cell, color: bad ? colors.danger : colors.success }}>
                    {r === "ends" && k === "gateway" ? "no gateway on the way" : bad ? OPEN : BLOCKED}</td>;
                })}
              </tr>
            )))}
          </tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18, marginBottom: 0 }}>
        <li><b>A later break of ML-KEM</b> opens the data in ways 2 and 3, whatever the QKD network does, because the data or its
          key crosses the first and the last stretch under ML-KEM. Only users inside a node of the QKD network, way 1, are
          not affected.</li>
        <li><b>A key of the users&apos; own</b> takes the relays and the gateways out of what has to be trusted. It does not help
          against that later break.</li>
        <li>So the QKD key adds to the whole way only as far as it reaches. ITU-T Technical Report XSTR.hyb-qsafe (06/2026),
          clause 8.3, names the need to make clear whether the protection from end to end comes from QKD, from post-quantum
          mechanisms or from both.</li>
        <li>Left out: authentication, attackers who change messages, and what the traffic&apos;s size and timing show.</li>
      </ul>
    </Panel>
  );
}
