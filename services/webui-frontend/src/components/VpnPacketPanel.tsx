import { useMemo, useState } from "react";
import { Link } from "react-router";
import { KeyIcon, LockIcon, T, Way } from "./archParts";
import ExportToolbar from "./ExportToolbar";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { colors } from "../lib/commonStyles";
import { innerSizes, LANE_NAMES, LAYERS, LISTENERS, listenerLine, PACKET_RECORD, packetRows, packetSteps, readableField, type Lane, type PacketRow } from "../lib/vpn/packets";
import { replayLog, type ReplayStep } from "../lib/replay/replay";
import { FIGURE_MIN_PX } from "../lib/layout";

export const VPN_PACKET_SVG_ID = "vpn-packet-svg";
const W = 860, LEFT = 44, RIGHT = 816, TOP = 34, FIRST = 76, ROW = 118, BAR = 40, SMALL = 50;
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const;
const n = (x: number) => x.toLocaleString("en-US");

/** Where each field of each row is: every row's packet lies exactly over its place in the next one. */
export function placePackets(rows: readonly PacketRow[]): { x: number; w: number }[][] {
  const place: { x: number; w: number }[][] = [];
  let from = LEFT, to = RIGHT;
  for (const row of [...rows].reverse()) {
    const inside = row.fields.findIndex((f) => f.of !== row.id), own = inside < 0 ? 0 : inside;
    if (!row.layer) { place.unshift([{ x: from, w: SMALL }, { x: from + SMALL, w: to - from - SMALL }]); break; }
    const behind = 2;
    place.unshift(row.fields.map((_, i) => (i < own ? { x: from + i * SMALL, w: SMALL } : i >= row.fields.length - behind ? { x: to - (row.fields.length - i) * SMALL, w: SMALL } : { x: 0, w: 0 })));
    from += own * SMALL; to -= behind * SMALL;
  }
  // A packet inside another has the places it had in its own row.
  rows.forEach((row, r) => { if (r) { const own = row.fields.findIndex((f) => f.of !== row.id); place[r - 1].forEach((p, i) => { place[r][own + i] = p; }); } });
  return place;
}

function Bracket({ from, to, y, colour, children }: { from: number; to: number; y: number; colour: string; children: string }) {
  return <g><path data-span="encrypted" d={`M${from + 2} ${y - 5}V${y}H${to - 2}V${y - 5}`} fill="none" stroke={colour} strokeWidth={1.4} /><T x={(from + to) / 2} y={y + 13} size={12} colour={colour}>{children}</T></g>;
}

export function VpnPacketFigure({ lane, inner, step, playing, known }: { lane: Lane; inner: number; step: ReplayStep | null; playing: boolean; known: readonly string[] }) {
  const rows = packetRows(lane, inner), places = placePackets(rows), H = TOP + FIRST + (rows.length - 1) * ROW + 14;
  const names = ["The application's packet", ...rows.slice(1).map((r, i) => (i === rows.length - 2 ? `${lane === "ipsec" ? "ESP" : r.id}'s packet, as it is on the wire` : `${r.id}'s packet, inside wg0`))];
  const at = step ? rows.findIndex((r) => r.id === step.lights?.[0]) : -1;
  return (
    <svg id={VPN_PACKET_SVG_ID} viewBox={`0 -22 ${W} ${H + 22}`} width="100%" role="img" style={{ display: "block", background: colors.panelDark, borderRadius: 8 }}
         aria-label={`An application's packet of ${n(inner)} bytes and what ${LANE_NAMES[lane]} makes of it, field by field, with what each tunnel encrypts`}>
      <T x={W / 2} y={-5} size={15} bold colour={colors.warn}>Sizes computed from the standards' formats, not a capture</T>
      <T x={LEFT - 20} y={18} size={13} colour={colors.textPri} bold>Alice</T><T x={RIGHT + 20} y={18} size={13} colour={colors.textPri} bold>Bob</T>
      {rows.map((row, r) => {
        const opened = row.layer !== null && rows.slice(r).every((x) => known.includes(x.id)); // this tunnel and all around it
        const y = r ? TOP + FIRST + (r - 1) * ROW : TOP, before = r > 1 ? y - ROW : TOP, bar = y + 20, on = r === at, open = row.fields.map((f) => readableField(f, known));
        const inside = row.fields.findIndex((f) => f.under.includes(row.id)), last = row.fields.length - 1, end = places[r][last - 1];
        return (
          <g key={row.id} data-row={row.id} data-bytes={row.bytes}>
            {on && <rect x={LEFT - 8} y={y - 2} width={RIGHT - LEFT + 16} height={(r ? ROW : FIRST) - 8} rx={6} fill={colors.active} opacity={0.6} />}
            <T x={W / 2} y={y + 13} size={13} colour={colors.textPri}>{`${names[r]}: ${n(row.bytes)} bytes`}</T>
            {row.fields.map((f, i) => {
              const { x, w } = places[r][i], hidden = f.under.length > 0, colour = !hidden ? colors.textSec : open[i] ? colors.danger : colors.success;
              return (
                <g key={i} data-field={f.name} data-of={f.of ?? "app"} data-readable={open[i]}>
                  <rect x={x + 1} y={bar} width={w - 2} height={BAR} rx={3} fill={hidden && !open[i] ? "#0f2a22" : colors.panelBg} stroke={colour} strokeWidth={f.of === row.id || !row.layer ? 1.8 : 0.8} strokeDasharray={hidden && open[i] ? "4 4" : undefined} />
                  <T x={x + w / 2} y={bar + 17} size={12} colour={colors.textPri}>{f.name}</T><T x={x + w / 2} y={bar + 32} size={11}>{n(f.bytes)}</T>
                </g>
              );
            })}
            {row.layer && <>
              <Bracket from={places[r][inside].x} to={end.x + end.w} y={bar + BAR + 10} colour={opened ? colors.danger : colors.success}>{`encrypted with ${row.layer.cipher}`}</Bracket>
              {row.layer.checksHeader && <path data-span="checked" d={`M${places[r][2].x + 2} ${bar + BAR + 27}V${bar + BAR + 32}H${end.x + end.w - 2}V${bar + BAR + 27}`} fill="none" stroke={colors.textSec} strokeWidth={1.4} />}
              {row.layer.checksHeader && <T x={places[r][2].x + 70} y={bar + BAR + 45} size={12}>checked by the ICV</T>}
              <g transform={`translate(${places[r][inside].x + 26} ${bar + BAR + 21}) scale(${opened ? 0.8 : 0.5})`}>{opened ? <KeyIcon x={0} y={0} colour={colors.danger} gap={false} /> : <LockIcon x={0} y={0} colour={colors.success} on={on} />}</g>
              <Way ps={[[LEFT - 20, before + 40], [LEFT - 20, bar + 20]]} colour={on && step?.actor === "a" ? colors.accent : colors.textSec} on={on && step?.actor === "a"} moving={playing} />
              <Way ps={[[RIGHT + 20, bar + 20], [RIGHT + 20, before + 40]]} colour={on && step?.actor === "b" ? colors.accent : colors.textSec} on={on && step?.actor === "b"} moving={playing} />
            </>}
          </g>
        );
      })}
      <Way ps={[[LEFT, H - 10], [RIGHT, H - 10]]} colour={step?.message ? colors.accent : colors.textSec} on={Boolean(step?.message)} moving={playing} />
    </svg>
  );
}

/** `/vpn`: one packet through each lane's tunnels (checklist row 2.21). */
export default function VpnPacketPanel({ narrow }: { narrow: boolean }) {
  const [lane, setLane] = useState<Lane>("ipsec");
  const [size, setSize] = useState(84);
  const [listener, setListener] = useState("none");
  const sizes = innerSizes(lane), inner = sizes.includes(size) ? size : sizes[sizes.length - 1];
  const steps = useMemo(() => packetSteps(lane, inner), [lane, inner]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const known = (LISTENERS[lane].find((l) => l.id === listener) ?? LISTENERS[lane][0]).known;
  const rows = packetRows(lane, inner), wire = rows[rows.length - 1].bytes;
  const fields = () => rows.flatMap((r) => r.fields.map((f) => ({ lane, listener_knows: known.join(" + ") || "no key", packet: r.id, field: f.name, bytes: f.bytes, added_by: f.of ?? "application", encrypted_by: f.under.join(" + "), readable_on_the_wire: readableField(f, known) })));
  const label = { ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" } as const, select = { minWidth: 0, maxWidth: "100%" } as const;
  return (
    <Panel title="One packet through each tunnel" style={{ marginTop: 16 }}>
      <p style={{ ...text, margin: "0 0 8px" }}>
        Drawn from the standards: RFC 4303, RFC 4106 and RFC 3948 for IPsec, the WireGuard paper&apos;s section 5.4.6 for WireGuard. The sizes are computed; packets of
        these sizes in a running stack had the same ones on {PACKET_RECORD.measured}, without Ethernet&apos;s own frame. Nothing is encrypted on this page.
      </p>
      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", marginBottom: 8 }}>
        <label style={label}>Lane
          <select value={lane} onChange={(e) => setLane(e.target.value as Lane)} style={select}>{(Object.keys(LAYERS) as Lane[]).map((l) => <option key={l} value={l}>{LANE_NAMES[l]}</option>)}</select></label>
        <label style={label}>The application&apos;s packet
          <select value={inner} onChange={(e) => setSize(Number(e.target.value))} style={select}>
            {sizes.map((s, i) => <option key={s} value={s}>{`${n(s)} bytes${s === 84 ? ", a ping" : i === sizes.length - 1 ? ", the largest that fits" : ""}`}</option>)}</select></label>
        <label style={label}>A listener on the wire knows
          <select value={known === LISTENERS[lane][0].known ? "none" : listener} onChange={(e) => setListener(e.target.value)} style={select}>{LISTENERS[lane].map((l) => <option key={l.id} value={l.id}>{l.label}</option>)}</select></label>
      </div>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the packet" />
      <ScrollRegion aria-label="The packet, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX }}><VpnPacketFigure lane={lane} inner={inner} step={state.cursor < 0 ? null : steps[state.cursor]} playing={state.playing} known={known} /></div>
      </ScrollRegion>
      <p style={{ ...text, margin: "8px 0 0" }}>Green, filled fields are encrypted; red, dashed ones are encrypted and open to this listener; grey ones are not encrypted in that packet.</p>
      <p role="status" style={{ ...text, color: colors.textPri, margin: "4px 0 8px" }}>{listenerLine(lane, inner, known)}</p>
      <p style={{ ...text, margin: "0 0 8px" }}>
        {LAYERS[lane].map((l) => `${l.name}'s keys come from ${l.keys}. `).join("")}
        {lane === "ipsec"
          ? <>The ICV covers the ESP header too: a changed SPI or sequence number is found. Nothing covers UDP and the outer IP header. How the keys are made: <Link to="/?tab=rotation">Key rotation</Link>.</>
          : <>The tag covers what is encrypted. The header in front has no check of its own, but its counter is the nonce and its index names the session, so a packet with either changed does not open. wg1 stops at 1,360 bytes, so that its largest packet fits into one of wg0.</>}
        {" "}Of the {n(wire)} bytes on the wire {n(wire - inner)} are {lane === "ipsec" ? "the tunnel's" : "the two tunnels'"}, {Math.round((100 * (wire - inner)) / wire)} %.
      </p>
      <ExportToolbar name="vpn-packet" logProvider={() => replayLog("the packet", steps, state)} pngTargetSelector={`#${VPN_PACKET_SVG_ID}`} csvProvider={fields}
                     jsonProvider={() => ({ lane, inner, wire, measured: PACKET_RECORD.measured, listener_knows: known, fields: fields() })} />
    </Panel>
  );
}
