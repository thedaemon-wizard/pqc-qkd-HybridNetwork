import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { expected, KINDS, PLACES, roundTripsSeen, seen, SESSIONS, setupsS, waits, type Kind } from "../lib/costs/published";

const COLOUR: Record<Kind, string> = { classical: colors.textMute, hybrid: colors.accent };
const W = 760, L = 150, R = 12, LANE = 62, TOP = 34, FROM = 0.05, TO = 15;
const x = (s: number) => L + (Math.log(s / FROM) / Math.log(TO / FROM)) * (W - L - R);
const laneY = (k: number) => TOP + k * LANE;
/** Dots in a pile, so that many at one place show as a block and one alone as one dot. */
const pile = (i: number) => 8 + (i % 9) * 5;
const H = laneY(KINDS.length) + 34;

function Setups() {
  const say = KINDS.map(({ id, name }) => { const s = seen(id); return `${name}: ${setupsS(id).length} set-ups, ${s.once} waited for a request to be sent again, ${s.ping} for the first ping`; }).join(". ");
  return (
    <svg id="published-setups" viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label={`Published set-up times on a line that loses 1 % of the client's packets, each a dot, on a logarithmic scale of seconds. ${say}.`}>
      {PLACES.map(({ id, afterS, name }) => { const at = x(afterS + 0.055), end = id === "twice"; return (
        <g key={id}>
          <line x1={at} x2={at} y1={TOP - 8} y2={laneY(KINDS.length)} stroke={colors.border} strokeDasharray="4 3" />
          <text x={end ? W - R : at + 2} y={end ? 10 : 24} fontSize={12} fill={colors.textSec} textAnchor={end ? "end" : "start"}>{afterS ? `+${afterS} s: ${name}` : name}</text>
        </g>); })}
      {KINDS.map(({ id, name }, k) => { const s = setupsS(id).sort((a, b) => a - b); return (
        <g key={id}>
          <line x1={L - 6} x2={W - R} y1={laneY(k + 1) - 2} y2={laneY(k + 1) - 2} stroke={colors.border} />
          <text x={0} y={laneY(k) + 30} fontSize={12} fill={colors.textPri}>{name}</text>
          <text x={0} y={laneY(k) + 45} fontSize={12} fill={colors.textMute}>{s.length} set-ups</text>
          {s.map((v, i) => { const w = waits(v), late = w.requests > 0 || w.ping; return late
            ? <path key={i} d="M-3.6 -3.6L3.6 3.6M-3.6 3.6L3.6 -3.6" transform={`translate(${x(v).toFixed(1)} ${laneY(k) + pile(i)})`} stroke={colors.warn} strokeWidth={1.6} />
            : <circle key={i} cx={x(v).toFixed(1)} cy={laneY(k) + pile(i)} r={1.8} fill={COLOUR[id]} />; })}
        </g>); })}
      {[0.1, 1, 10].map((s) => <text key={s} x={x(s)} y={H - 18} fontSize={12} fill={colors.textMute} textAnchor="middle">{s} s</text>)}
      <text x={(L + W - R) / 2} y={H - 3} fontSize={12} fill={colors.textSec} textAnchor="middle">Time until the first ping is answered through the tunnel</text>
    </svg>
  );
}

const small = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, maxWidth: 860 };
const th = { ...cell, textAlign: "left" as const, color: colors.textPri };
/** strongSwan set-ups that another group published, beside the count of packets and waits that this page uses. */
export default function PublishedSessionsPanel() {
  const rows = [
    { what: "Round trips until the first ping is answered", of: (k: (typeof KINDS)[number]) => [(k.exchanges + 1).toString(), roundTripsSeen(k.id).toFixed(2)] },
    ...(["once", "twice", "ping"] as const).map((p) => ({
      what: { once: "Set-ups in which a request was sent again (4 s)", twice: "of these, sent again twice (11.2 s)", ping: "Set-ups in which the first ping was sent again (1 s)" }[p],
      of: (k: (typeof KINDS)[number]) => [expected(k.id)[p].toFixed(1), seen(k.id)[p].toString()] })),
  ];
  return (
    <Panel title="The same count beside another group's 720 set-ups between two servers" style={{ marginTop: 12 }}>
      <ScrollRegion aria-label="Published set-up times on a line that loses packets"><div style={{ minWidth: 640 }}><Setups /></div></ScrollRegion>
      <ScrollRegion aria-label="Counted and published">
        <table style={{ borderCollapse: "collapse", minWidth: 560, fontSize: 12, marginTop: 6 }}>
          <thead>
            <tr><th style={th} />{KINDS.map((k) => <th key={k.id} style={th} colSpan={2} scope="colgroup">{k.name}</th>)}</tr>
            <tr><th style={th} />{KINDS.flatMap((k) => ["counted here", "from their data"].map((h) => <th key={k.id + h} style={th} scope="col">{h}</th>))}</tr>
          </thead>
          <tbody>{rows.map((r) => <tr key={r.what}><th scope="row" style={{ ...th, fontWeight: 400 }}>{r.what}</th>{KINDS.flatMap((k) => r.of(k).map((v, i) => <td key={k.id + i} style={cell}>{v}</td>))}</tr>)}</tbody>
        </table>
      </ScrollRegion>
      <p style={{ ...small, marginBottom: 0 }}>
        Dots are set-ups, crosses those that waited. They come from strongSwan {SESSIONS.strongswan} between virtual machines on two servers, the client with 1, 2 or 4 CPUs, on a line that delayed what the client sent by{" "}
        {SESSIONS.one_way_s * 1000} ms and dropped {SESSIONS.loss * 100} % of it; the way back was untouched. The time runs from the start of the set-up; their round trips are the median with that delay less the median without it, over {SESSIONS.one_way_s * 1000} ms. Counted here: the exchanges of the handshake and one ping, and for each request the chance that one of its
        packets is lost. So ML-KEM-768 adds one round trip, and more set-ups wait because its key takes more packets. With counts this small, agreement
        shows that nothing large is missing, no more: two set-ups lost the same request twice, where fewer than one is expected.
      </p>
      <p style={{ ...small, marginBottom: 0 }}>
        The sizes of the messages are not in the data. Those of this repository&apos;s own lane are used, to count the packets on lines with an MTU of 400, 800 and 1,500 bytes.
        Data: {SESSIONS.creators}, <a href={`https://doi.org/${SESSIONS.doi}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>pqc-vpn-measurements v{SESSIONS.version}</a> (2026), {SESSIONS.licence}. Changed:
        only the set-up times of the IPsec sessions are used. Their article is submitted, not yet published.
      </p>
    </Panel>
  );
}
