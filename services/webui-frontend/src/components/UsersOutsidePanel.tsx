import { useState } from "react";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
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
const BLOCKED = "stays closed", OPEN = "is read";

function Figure({ reach, inner, open }: { reach: Reach; inner: boolean; open: readonly boolean[] }) {
  const inside = reach === "ends", keys = keysOn(reach, inner), X = [60, 270, 510, 720];
  const node = (x: number, label: string, colour: string) => (
    <g>
      <rect x={x - 46} y={78} width={92} height={38} rx={6} fill={colors.panelDark} stroke={colour} strokeWidth={1.5} />
      <text x={x} y={101} fontSize={12} fontWeight={600} textAnchor="middle" fill={colors.textPri}>{label}</text>
    </g>
  );
  return (
    <svg viewBox="0 0 780 172" width="100%" role="img"
         aria-label={PORTIONS.map((p, i) => `${p}: ${keys[i]}, ${open[i] ? OPEN : BLOCKED}`).join("; ")}>
      <rect x={inside ? 6 : 212} y={58} width={inside ? 768 : 356} height={106} rx={10} fill="none" stroke={colors.qkd} strokeDasharray="6 4" />
      <text x={390} y={154} fontSize={12} textAnchor="middle" fill={colors.qkd}>QKD network, with its relays</text>
      {PORTIONS.map((p, i) => {
        const colour = open[i] ? colors.danger : colors.success, mid = (X[i] + X[i + 1]) / 2;
        return (
          <g key={p}>
            <line x1={X[i] + 46} x2={X[i + 1] - 46} y1={97} y2={97} stroke={colour} strokeWidth={4} strokeDasharray={open[i] ? "4 5" : undefined} />
            <text x={mid} y={26} fontSize={12} textAnchor="middle" fill={colors.textPri}>{keys[i]}</text>
            <text x={mid} y={44} fontSize={12} textAnchor="middle" fill={colour}>{open[i] ? OPEN : BLOCKED}</text>
          </g>
        );
      })}
      {node(X[0], "User A", colors.accent)}{node(X[3], "User B", colors.accent)}
      {node(X[1], inside ? "relay" : "gateway", colors.qkd)}{node(X[2], inside ? "relay" : "gateway", colors.qkd)}
    </svg>
  );
}

export default function UsersOutsidePanel() {
  const [reach, setReach] = useState<Reach>("middle");
  const [inner, setInner] = useState(false);
  const [events, setEvents] = useState<Events>({ ...NONE, mlkem: true });
  const open = readable(reach, inner, events), read = open.some(Boolean);
  return (
    <Panel title="What protects users outside the QKD network? (a model)" style={{ marginTop: 8 }}>
      <p style={{ ...text, marginTop: 0 }}>
        The run above has a QKD device at each site. A phone, a car or a branch office has none, and its data crosses a stretch
        that no QKD key covers. ITU-T Y Suppl. 79 (11/2023), clause 8, describes three ways to use a QKD key in an end-to-end
        service. Choose one, and what has happened: the page works out from the keys alone which stretch can be read. No
        cryptography runs here. The other cryptography is ML-KEM; the supplement leaves post-quantum algorithms out of its scope.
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
      <ScrollRegion aria-label="The way between the two users">
        <div style={{ minWidth: 640, maxWidth: 860 }}><Figure reach={reach} inner={inner} open={open} /></div>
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
