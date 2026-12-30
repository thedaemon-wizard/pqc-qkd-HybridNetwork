import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import ExportToolbar from "../components/ExportToolbar";
import KPI from "../components/KPI";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import PublishedSessionsPanel from "../components/PublishedSessionsPanel";
import ScrollRegion from "../components/ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import {
  chainBps, costsCsv, demandBps, DROPS_AFTER_S, EXCHANGES, FIELD, gigabytesPerKey, LANE, linkBps, LOSSES, LOSSY, lossyCell, lossyMean, MEASURED, nameOf, OPENIKED, openikedSeconds,
  RELAY_EVERY_KM, RETRIES, ROTATION_S, roundTrips, strongswanSeconds, unfinished, type ExchangeId,
} from "../lib/costs/costs";
import { expected, KINDS, roundTripsSeen, seen, SESSIONS } from "../lib/costs/published";
import { narrowColumns, useNarrowLayout } from "../lib/layout";

const text = { fontSize: 13, color: colors.textSec, lineHeight: 1.6, maxWidth: 860 };
const small = { ...text, fontSize: 12 };
const COLOUR: Record<ExchangeId, string> = { classical: colors.textMute, hybrid: colors.accent, "hybrid-ppk": colors.success, "hybrid-1024": colors.warn };
/** Each exchange's points have a shape of their own. */
const Point = ({ id, x, y, hollow }: { id: ExchangeId; x: number; y: number; hollow?: boolean }) => (
  <path d={{ classical: "M-3.5 0A3.5 3.5 0 1 0 3.5 0A3.5 3.5 0 1 0 -3.5 0Z", hybrid: "M0 -4.5L4.5 3.5H-4.5Z", "hybrid-ppk": "M-3.5 -3.5H3.5V3.5H-3.5Z", "hybrid-1024": "M0 -5L5 0L0 5L-5 0Z" }[id]}
        transform={`translate(${x} ${y})`} stroke={COLOUR[id]} strokeWidth={1.5} fill={hollow ? colors.panelBg : COLOUR[id]} />
);
/** strongSwan with the other timer is dashed. */
const dashOf = (firstS: number) => (firstS === 4 ? undefined : "6 4");
const n = (v: number) => v.toLocaleString("en");
const Paper = ({ id }: { id: string }) => <a href={`https://arxiv.org/abs/${id}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:{id}</a>;
const at = MEASURED.handshake;
const speed = MEASURED.traffic.gbps;
const LANE_COST = at["0"][LANE];
const range = ({ min, max }: { min: number; max: number }) => `${min.toFixed(1)} to ${max.toFixed(1)}`;

/** Bars with their names above them and their values at the end: readable at any width. */
function Bars({ label, rows, unit, digits = 0 }: { label: string; rows: { name: string; value: number; colour: string; note?: string }[]; unit: string; digits?: number }) {
  const W = 360, ROW = 34, top = Math.max(...rows.map((r) => r.value));
  const said = (v: number) => `${v.toLocaleString("en", { minimumFractionDigits: digits, maximumFractionDigits: digits })} ${unit}`;
  return (
    <svg viewBox={`0 -4 ${W} ${rows.length * ROW + 8}`} width="100%" style={{ maxWidth: 520, display: "block" }} role="img"
         aria-label={`${label}. ${rows.map((r) => `${r.name}: ${said(r.value)}${r.note ? `, ${r.note}` : ""}`).join("; ")}.`}>
      {rows.map((r, i) => (
        <g key={r.name} transform={`translate(0 ${i * ROW})`}>
          <text x={0} y={12} fontSize={12} fill={colors.textPri}>{r.name}</text>
          <text x={W} y={12} fontSize={12} fill={colors.textSec} textAnchor="end">{said(r.value)}{r.note ? `, ${r.note}` : ""}</text>
          <rect x={0} y={18} width={W} height={8} rx={2} fill={colors.panelDark} />
          <rect x={0} y={18} width={Math.max(1.5, (r.value / top) * W)} height={8} rx={2} fill={r.colour} />
        </g>
      ))}
    </svg>
  );
}

/** One minute of the lane: keys above, traffic below, each stretch of traffic in the colour of the key it is under. */
function TwoLayers() {
  const W = 760, L = 12, x = (s: number) => L + (s / 60) * (W - 2 * L);
  const keys = [{ from: 0, colour: colors.accent }, { from: ROTATION_S, colour: colors.success }];
  return (
    <svg id="costs-layers" viewBox={`0 0 ${W} 176`} width="100%" role="img"
         aria-label={`One minute of the IPsec lane. Above, the control layer: a handshake of ${n(LANE_COST.bytes)} bytes every ${ROTATION_S} seconds. Below, the data layer: ESP without a pause, ${gigabytesPerKey().toFixed(1)} gigabytes under each key at the speed measured here.`}>
      <text x={L} y={16} fontSize={13} fill={colors.textPri}>The control layer: a new key every {ROTATION_S} s (drawn wider than it is)</text>
      <line x1={L} x2={W - L} y1={62} y2={62} stroke={colors.border} />
      {keys.map((k) => (
        <g key={k.from}>
          <rect x={x(k.from)} y={34} width={4} height={28} fill={k.colour} />
          <text x={x(k.from) + 10} y={45} fontSize={12} fill={colors.textSec}>{n(LANE_COST.bytes)} bytes in {LANE_COST.packets} packets</text>
          <text x={x(k.from) + 10} y={59} fontSize={12} fill={colors.textSec}>{LANE_COST.ms.median.toFixed(1)} ms on one machine</text>
          <line x1={x(k.from) + 2} x2={x(k.from) + 2} y1={62} y2={112} stroke={k.colour} strokeDasharray="3 3" />
        </g>
      ))}
      <text x={L} y={92} fontSize={13} fill={colors.textPri} style={{ paintOrder: "stroke" }} stroke={colors.panelBg} strokeWidth={4}>The data layer: ESP with AES-256-GCM, without a pause</text>
      {keys.map((k) => (
        <g key={k.from}>
          <rect x={x(k.from)} y={112} width={x(ROTATION_S) - x(0)} height={34} fill={k.colour} opacity={0.3} />
          <text x={x(k.from + ROTATION_S / 2)} y={133} fontSize={12} fill={colors.textPri} textAnchor="middle">
            {gigabytesPerKey().toFixed(1)} GB under one key, at {speed.esp.median.toFixed(1)} Gbit/s
          </text>
        </g>
      ))}
      {[0, 30, 60].map((s) => <text key={s} x={x(s)} y={166} fontSize={12} fill={colors.textMute} textAnchor={s === 0 ? "start" : s === 60 ? "end" : "middle"}>{s} s</text>)}
    </svg>
  );
}

const PERCENT = Array.from({ length: 21 }, (_, i) => i / 2);
const WAITS = [0.5, 1, 2, 4];
/** Points measured, squares published, lines calculated from the packets and the wait alone; the reader's own wait in the lane's colour. */
function Lossy({ ownWaitS }: { ownWaitS: number }) {
  const W = 420, H = 250, L = 34, R = 12, T = 10, B = 40, top = 6;
  const x = (loss: number) => L + (loss / 10) * (W - L - R), y = (s: number) => T + (1 - Math.min(top, s) / top) * (H - T - B);
  const line = (seconds: (loss: number) => number) => PERCENT.map((p) => `${x(p).toFixed(1)},${y(seconds(p / 100)).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" style={{ maxWidth: 560, display: "block" }} role="img"
         aria-label={`Mean handshake in seconds against the share of packets lost, with 50 ms each way. ${LOSSY.map(({ id, exchange, firstS }) => `${nameOf(exchange)}, first wait ${firstS} s: ${LOSSES.map((l) => `${lossyMean(id, l).toFixed(2)} at ${l} %`).join(", ")}`).join(". ")}. Published for openiked at 10 and 100 Mbit/s: ${LOSSES.map((l, i) => `${OPENIKED.at10Mbit[i]} and ${OPENIKED.at100Mbit[i]} at ${l} %`).join(", ")}. Calculated for the lane with a first wait of ${ownWaitS} s: ${LOSSES.map((l) => `${strongswanSeconds(LANE, Number(l) / 100, ownWaitS, 1.8).toFixed(2)} at ${l} %`).join(", ")}.`}>
      {[0, 1, 2, 3, 4, 5, 6].map((s) => (
        <g key={s}>
          <line x1={L} x2={W - R} y1={y(s)} y2={y(s)} stroke={colors.border} />
          <text x={L - 6} y={y(s) + 4} fontSize={12} fill={colors.textMute} textAnchor="end">{s}</text>
        </g>
      ))}
      {[0, 2, 5, 10].map((l) => <text key={l} x={x(l)} y={H - B + 16} fontSize={12} fill={colors.textMute} textAnchor="middle">{l}</text>)}
      <text x={(L + W - R) / 2} y={H - 6} fontSize={12} fill={colors.textSec} textAnchor="middle">Packets lost (%); mean handshake in seconds</text>
      <polyline fill="none" stroke={colors.success} strokeWidth={3} opacity={0.55} points={line((p) => strongswanSeconds(LANE, p, ownWaitS, 1.8))} />
      <polyline fill="none" stroke={colors.textPri} strokeWidth={1.2} strokeDasharray="1 3" points={line(openikedSeconds)} />
      {LOSSY.map(({ id, exchange, firstS, factor }) => (
        <g key={id} stroke={COLOUR[exchange]} fill={COLOUR[exchange]}>
          <polyline fill="none" strokeWidth={1.5} strokeDasharray={dashOf(firstS)} points={line((p) => strongswanSeconds(exchange, p, firstS, factor))} />
          {LOSSES.map((l) => { const s = lossyMean(id, l), e = lossyCell(id, l).ms.sem / 1000; return <line key={l} x1={x(Number(l))} x2={x(Number(l))} y1={y(s - e)} y2={y(s + e)} strokeWidth={1.2} />; })}
          {LOSSES.map((l) => <Point key={l} id={exchange} x={x(Number(l))} y={y(lossyMean(id, l))} hollow={firstS !== 4} />)}
        </g>
      ))}
      {[OPENIKED.at10Mbit, OPENIKED.at100Mbit].map((v, k) => v.map((s, i) => (
        <rect key={`${k}-${i}`} x={x(Number(LOSSES[i])) - 3.5} y={y(s) - 3.5} width={7} height={7} fill="none" stroke={colors.textPri} />
      )))}
    </svg>
  );
}

const LENGTHS = Array.from({ length: 101 }, (_, i) => i * 2);
function KeyAgainstLength() {
  const W = 420, H = 250, L = 40, R = 12, T = 10, B = 40, DECADES = 7;
  const x = (km: number) => L + (km / 200) * (W - L - R), y = (bps: number) => T + (1 - Math.max(0, Math.log10(bps)) / DECADES) * (H - T - B);
  const line = (rate: (km: number) => number) => LENGTHS.filter((km) => rate(km) > 0).map((km) => `${x(km).toFixed(1)},${y(rate(km)).toFixed(1)}`).join(" ");
  const need = demandBps(ROTATION_S);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" style={{ maxWidth: 560, display: "block" }} role="img"
         aria-label={`Key rate in bit/s, logarithmic, against the length of the fibre. One link ends below ${LENGTHS.find((km) => linkBps(km) <= 0)} km; with a trusted node at least every ${RELAY_EVERY_KM} km the rate at 200 km is ${chainBps(200).toExponential(1)}. One tunnel that takes a 256-bit key every ${ROTATION_S} s needs ${need.toFixed(1)}. Measured in a field trial: ${n(FIELD.keyBps)} at ${FIELD.km} km.`}>
      {Array.from({ length: DECADES + 1 }, (_, d) => (
        <g key={d}>
          <line x1={L} x2={W - R} y1={y(10 ** d)} y2={y(10 ** d)} stroke={colors.border} />
          <text x={L - 6} y={y(10 ** d) + 4} fontSize={12} fill={colors.textMute} textAnchor="end">1e{d}</text>
        </g>
      ))}
      {[0, 50, 100, 150, 200].map((km) => <text key={km} x={x(km)} y={H - B + 16} fontSize={12} fill={colors.textMute} textAnchor="middle">{km}</text>)}
      <text x={(L + W - R) / 2} y={H - 6} fontSize={12} fill={colors.textSec} textAnchor="middle">Fibre between the two sites (km); key rate in bit/s</text>
      <polyline fill="none" stroke={colors.accent} strokeWidth={2} strokeDasharray="6 4" points={line(chainBps)} />
      <polyline fill="none" stroke={colors.success} strokeWidth={2} points={line(linkBps)} />
      <line x1={L} x2={W - R} y1={y(need)} y2={y(need)} stroke={colors.warn} strokeWidth={2} strokeDasharray="2 3" />
      <rect x={x(FIELD.km) - 4} y={y(FIELD.keyBps) - 4} width={8} height={8} fill="none" stroke={colors.textPri} strokeWidth={1.5} />
    </svg>
  );
}

const Key = ({ colour, dash, box, wide, point, children }: { colour: string; dash?: string; box?: boolean; wide?: boolean; point?: ExchangeId; children: ReactNode }) => (
  <li>
    <svg width="24" height="12" viewBox="0 -2 24 12" aria-hidden="true" style={{ marginRight: 6 }}>
      {box ? <rect x="9" y="1" width="6" height="6" fill="none" stroke={colour} /> : <line x1="0" x2="24" y1="4" y2="4" stroke={colour} strokeWidth={wide ? 3 : 2} opacity={wide ? 0.55 : 1} strokeDasharray={dash} />}
      {point && <Point id={point} x={12} y={4} hollow={dash !== undefined} />}
    </svg>
    {children}
  </li>
);
const legend = { listStyle: "none", padding: 0, margin: "8px 0 0", fontSize: 12, color: colors.textSec, lineHeight: 1.7 } as const;

/** `/?tab=costs`: bytes, time, key and speed of the hybrid in the IPsec lane, measured on one machine, beside published numbers. */
export default function HybridCosts() {
  const narrow = useNarrowLayout();
  const [ownWaitS, setOwnWaitS] = useState(1);
  const pair = { display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(auto-fit, minmax(400px, 1fr))"), gap: 12, marginTop: 12 };
  const extra = (["0", "10"] as const).map((d) => at[d][LANE].ms.median - at[d].classical.ms.median);
  const slower = Math.round((1 - speed["esp-rotating"].median / speed.esp.median) * 100);
  const slowdown = slower === 0 ? "the same as" : `${Math.abs(slower)} % ${slower > 0 ? "lower" : "higher"} than`;
  const json = () => ({ measured: MEASURED, published: { openiked: OPENIKED, fieldTrial: FIELD, strongswanSetups: SESSIONS },
    publishedSetups: KINDS.map(({ id, exchanges }) => ({ exchange: id, round_trips: { counted: exchanges + 1, published: roundTripsSeen(id) }, waited: { counted: expected(id), published: seen(id) } })),
    calculatedSeconds: { loss_percent: PERCENT, first_wait_chosen_s: ownWaitS, lane_with_chosen_wait: PERCENT.map((p) => strongswanSeconds(LANE, p / 100, ownWaitS, 1.8)),
      ...Object.fromEntries(LOSSY.map(({ id, exchange, firstS, factor }) => [id, PERCENT.map((p) => strongswanSeconds(exchange, p / 100, firstS, factor))])),
      openiked: PERCENT.map((p) => openikedSeconds(p / 100)) },
    keyRate: LENGTHS.map((km) => ({ km, one_link_bps: linkBps(km), with_trusted_nodes_bps: chainBps(km) })) });
  return (
    <div>
      <PageHeader title="What the hybrid costs" subtitle={<>
        ML-KEM and a QKD key are paid for when the key changes, in bytes and in round trips, and not while traffic flows. These are the
        IPsec lane&apos;s numbers, measured on one machine on {MEASURED.runs_of.handshake.measured}, beside those of other groups. It is a recording, not a live view.</>} />
      <div style={{ marginBottom: 12 }}>
        <ExportToolbar name="hybrid-costs" animated={false} pngTargetSelector="#hybrid-costs" jsonProvider={json} csvProvider={() => costsCsv(ownWaitS)} />
      </div>
      <div id="hybrid-costs">
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(3, 1fr)"), gap: 12, marginBottom: 12 }}>
          <KPI label="Bytes of one key change" value={`${n(LANE_COST.bytes)} bytes`} note={`${n(at["0"].classical.bytes)} without ML-KEM and the QKD key`} />
          <KPI label="Time that ML-KEM-768 and the QKD key add" value={`${extra[0].toFixed(1)} ms`} note={`${extra[1].toFixed(0)} ms when the sites are 10 ms apart: one more round trip`} />
          <KPI label="Speed of the traffic while the key changes every 5 s" value={`${speed["esp-rotating"].median.toFixed(1)} Gbit/s`} note={`${speed.esp.median.toFixed(1)} under one key; one TCP stream, limited by the CPU`} />
        </div>
        <Panel title="Two layers: keys change now and then, traffic flows all the time">
          <ScrollRegion aria-label="The control layer and the data layer">
            <div style={{ minWidth: 600 }}><TwoLayers /></div>
          </ScrollRegion>
          <p style={{ ...small, marginBottom: 0 }}>
            A key of 256 bits is all that QKD has to deliver for {gigabytesPerKey().toFixed(1)} GB of traffic, so a key rate far below the line rate is
            enough. In a field trial over {FIELD.km} km of fibre in Singapore the QKD system made {(FIELD.keyBps / 1000).toFixed(1)} kbit/s, about{" "}
            {Math.round(FIELD.keyBps / 256)} keys a second. One tunnel took one key every {FIELD.refreshS} s and carried {FIELD.tunnelGbps} Gbit/s, and{" "}
            {FIELD.tunnels} tunnels {FIELD.totalGbps} Gbit/s together, on commercial firewalls (<Paper id={FIELD.arxiv} />).
          </p>
        </Panel>

        <div style={pair}>
          <Panel title="Bytes: one IKEv2 handshake">
            <Bars label="The IKE messages of one handshake, both ways" unit="bytes"
                  rows={EXCHANGES.map(({ id, name }) => ({ name, value: at["0"][id].bytes, colour: COLOUR[id], note: `${at["0"][id].packets} packets` }))} />
            <p style={{ ...small, marginBottom: 0 }}>
              The IKE messages, both ways, until the tunnel is up; the IP and UDP headers come on top. ML-KEM&apos;s key and ciphertext go in an exchange of their own
              (IKE_INTERMEDIATE), cut so that no packet is over 1,280 bytes. ML-KEM-768&apos;s request is 1,249 bytes, one more than fits, so
              it takes two packets. The QKD key is never sent: the handshake only names it. The key_ID and the key requests around it are on <Link to="/?tab=rotation">Key rotation</Link>.
            </p>
          </Panel>
          <Panel title="Time: round trips decide it">
            <Bars label="Median time of one handshake with 10 ms each way" unit="ms" digits={1}
                  rows={EXCHANGES.map(({ id, name }) => ({ name, value: at["10"][id].ms.median, colour: COLOUR[id], note: `${Math.round(roundTrips(id))} round trips` }))} />
            <p style={{ ...small, marginBottom: 0 }}>
              With 10 ms each way between the ends. With no added delay the four take{" "}
              {EXCHANGES.map(({ id }) => at["0"][id].ms.median.toFixed(1)).join(", ")} ms: the arithmetic of ML-KEM is a small part, and the
              added round trip is what grows with the distance.
            </p>
          </Panel>
        </div>

        <div style={pair}>
          <Panel title="On a line that loses packets">
            <label style={{ ...small, display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", marginBottom: 4 }}>
              The lane with a first wait of
              <select aria-label="First wait before a message is sent again" value={ownWaitS} onChange={(e) => setOwnWaitS(Number(e.target.value))}>
                {WAITS.map((w) => <option key={w} value={w}>{w} s{w === 4 ? ", as shipped" : ""}</option>)}
              </select>
              takes {strongswanSeconds(LANE, 0.05, ownWaitS, 1.8).toFixed(2)} s at 5 % (calculated)
            </label>
            <Lossy ownWaitS={ownWaitS} />
            <ul style={legend}>
              {LOSSY.map(({ id, exchange, firstS }) => <Key key={id} colour={COLOUR[exchange]} dash={dashOf(firstS)} point={exchange}>{nameOf(exchange)}, first wait {firstS} s</Key>)}
              <Key colour={colors.success} wide>wide and pale: the lane with the wait chosen above</Key>
              <Key colour={colors.textPri} box>openiked with ML-KEM-1024, published, at 10 and 100 Mbit/s (<Paper id={OPENIKED.arxiv} />, Figure 15); dotted, its line</Key>
            </ul>
            <p style={{ ...small, marginBottom: 0 }}>
              Points are measured: strongSwan {MEASURED.runs_of.lossy.machine.strongswan}, the mean of {MEASURED.lossy.hybrid["0"].runs} handshakes, 50 ms each way, with the paper&apos;s jitter and
              reordering, and a bar for its standard error{unfinished > 0 && `; ${unfinished} of the ${n(LOSSY.length * LOSSES.length * MEASURED.lossy.hybrid["0"].runs)} did not come up and are in no mean`}. Lines
              are calculated from the packets of each exchange and from how the two ends wait: strongSwan sends again after 4 s by default,
              openiked after 2 s, both give up after {RETRIES} times, and strongSwan&apos;s responder drops a setup that is not finished after{" "}
              {DROPS_AFTER_S.strongswan} s. openiked also cuts the same key into four pieces where strongSwan makes two. So ML-KEM costs more on a bad line because it needs more packets, and a shorter wait
              (<code>retransmit_timeout</code>) wins most of that back, as long as it is well above the round trip.
            </p>
          </Panel>
          <Panel title="Distance: the key that has to be there">
            <KeyAgainstLength />
            <ul style={legend}>
              <Key colour={colors.success}>one link: this repository&apos;s finite-key model, its shipped parameters</Key>
              <Key colour={colors.accent} dash="6 4">with a trusted node at least every {RELAY_EVERY_KM} km, each link with devices of its own</Key>
              <Key colour={colors.warn} dash="2 3">what one tunnel needs: 256 bits every {ROTATION_S} s, {demandBps(ROTATION_S).toFixed(1)} bit/s</Key>
              <Key colour={colors.textPri} box>measured in the field trial: {(FIELD.keyBps / 1000).toFixed(1)} kbit/s at {FIELD.km} km and {FIELD.lossDb} dB</Key>
            </ul>
            <p style={{ ...small, marginBottom: 0 }}>
              A model, not a measurement, and not of the field trial&apos;s system: it assumes a 1 GHz source and detectors of its own. A trusted node can read the keys it passes on; what the PQC layer changes about that is on{" "}
              <Link to="/protocol-lab">Protocol Lab</Link>, and the parameters are on <Link to="/physics">Physics Params</Link>.
            </p>
          </Panel>
        </div>

        <PublishedSessionsPanel />

        <Panel title="Speed: with one key and with a changing one" style={{ marginTop: 12 }}>
          <Bars label="One TCP stream between two containers on one machine" unit="Gbit/s" digits={1} rows={[
            { name: "ESP, AES-256-GCM, one key", value: speed.esp.median, colour: colors.success, note: range(speed.esp) },
            { name: "ESP, a new key every 5 s", value: speed["esp-rotating"].median, colour: colors.success, note: range(speed["esp-rotating"]) },
            { name: "WireGuard, ChaCha20-Poly1305", value: speed.wireguard.median, colour: colors.accent, note: range(speed.wireguard) },
          ]} />
          <p style={{ ...small, marginBottom: 0 }}>
            One TCP stream in the kernel of one desktop CPU ({MEASURED.runs_of.traffic.machine.cpu}), {MEASURED.traffic.repeats} runs of {MEASURED.traffic.seconds} s,
            median and range. The same stream without a tunnel reaches {speed.plain.median.toFixed(0)} Gbit/s, because nothing leaves the machine: these are not the
            speeds of a network or a product, and the two tunnels&apos; ciphers use the CPU differently. What they show is the effect of a new key: with a
            handshake every 5 s, {MEASURED.traffic.rotations_under_traffic} of them under the traffic, the median is {slowdown} under one key, {speed["esp-rotating"].median >= speed.esp.min && speed["esp-rotating"].median <= speed.esp.max ? "inside" : "outside"} the range of those runs.
          </p>
        </Panel>
      </div>

      <Panel title="How these numbers were measured, and what they do not say" style={{ marginTop: 12 }}>
        <div style={text}>
          <p style={{ marginTop: 0 }}>
            <code>benchmarks/hybrid_costs.py</code> starts two containers from the lane&apos;s own strongSwan image with the lane&apos;s cipher suites,
            identities, preshared-key authentication and UDP encapsulation, and nothing else of the stack: {at["0"][LANE].runs} handshakes of each kind for each line,
            timed by charon&apos;s own clock from the first message to the tunnel. Delay and loss are added by the kernel (netem). CI runs the
            same program on every change and holds the bytes and the round trips to the ones here.
          </p>
          <p>
            The PPK here is a random value that both ends already have. Getting it is not in these times: a key request to the KME and
            the key_ID to the other side come first, step by step on <Link to="/?tab=rotation">Key rotation</Link>.
          </p>
          <ScrollRegion aria-label="Where the published numbers come from">
            <table style={{ borderCollapse: "collapse", width: "100%", minWidth: 560, fontSize: 12 }}>
              <thead><tr>{["Published", "What it is", "What it is not"].map((h) => <th key={h} scope="col" style={{ ...cell, textAlign: "left", color: colors.textPri }}>{h}</th>)}</tr></thead>
              <tbody>
                <tr>
                  <td style={cell}><Paper id={OPENIKED.arxiv} /></td>
                  <td style={cell}>Eight ways to carry large KEMs in IKEv2, on two machines, with 80 to 200 handshakes for each line. Its standard way is the one strongSwan uses.</td>
                  <td style={cell}>The values were read from the figure&apos;s drawing, not from the data set.</td>
                </tr>
                <tr>
                  <td style={cell}><Paper id={FIELD.arxiv} /></td>
                  <td style={cell}>45 days of a commercial QKD system and 24 hours of traffic at 100 Gbit/s between two data centres.</td>
                  <td style={cell}>Its key exchange is a modified IKEv2 with the QKD key in place of a Diffie-Hellman exchange when a tunnel&apos;s key is renewed, not RFC 8784&apos;s PPK.</td>
                </tr>
              </tbody>
            </table>
          </ScrollRegion>
        </div>
      </Panel>
    </div>
  );
}
