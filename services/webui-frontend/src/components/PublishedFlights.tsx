import { colors } from "../lib/commonStyles";
import { INITIAL_WINDOW, quicLimit, withCommas } from "../lib/tls/firstFlight";
import { FLIGHTS, flightsOver, quicTrips, tcpTrips } from "../lib/tls/publishedFlights";
import ScrollRegion from "./ScrollRegion";

export interface Made { set: string; clientHello: number; records: number[]; messages: number[] }
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, textAlign: "left" as const, verticalAlign: "top" as const };
const W = 760, L = 178, R = 14, ROW = 40, TOP = 34;

/** The page's sizes and the published ones as bars, against what each protocol lets the server send first. */
function Sizes({ rows, limit }: { rows: { name: string; here: number; there: number }[]; limit: number }) {
  const most = Math.max(INITIAL_WINDOW, ...rows.map((r) => Math.max(r.here, r.there))) * 1.04, x = (n: number) => L + (n / most) * (W - L - R), H = TOP + rows.length * ROW + 12;
  return (
    <svg id="published-flights" viewBox={`0 0 ${W} ${H}`} width="100%" role="img"
         aria-label={`The server's first answer in bytes, this page's and the published one. ${rows.map((r) => `${r.name}: ${withCommas(r.here)} and ${withCommas(r.there)}`).join("; ")}. QUIC lets it send ${withCommas(limit)} first, TCP ${withCommas(INITIAL_WINDOW)}.`}>
      <defs><pattern id="flight-here" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill={colors.panelDark} /><line x1="0" x2="0" y1="0" y2="6" stroke={colors.textSec} strokeWidth="3" /></pattern></defs>
      {rows.map((r, i) => (
        <g key={r.name} transform={`translate(0 ${TOP + i * ROW})`}>
          <text x={0} y={19} fontSize={12} fill={colors.textPri}>{r.name}</text>
          <rect x={L} y={3} width={x(r.here) - L} height={12} fill="url(#flight-here)" stroke={colors.textSec} strokeWidth={0.8} />
          <rect x={L} y={18} width={x(r.there) - L} height={12} fill={colors.accent} />
        </g>
      ))}
      {[{ n: limit, name: "QUIC", dash: "2 3" }, { n: INITIAL_WINDOW, name: "TCP", dash: "7 4" }].map(({ n, name, dash }) => (
        <g key={name}>
          <line x1={x(n)} x2={x(n)} y1={TOP - 12} y2={H - 6} stroke={colors.warn} strokeWidth={1.6} strokeDasharray={dash} />
          <text x={x(n) - 4} y={TOP - 18} fontSize={12} fill={colors.textSec} textAnchor={name === "TCP" ? "end" : "middle"}>{name}: {withCommas(n)} first</text>
        </g>
      ))}
    </svg>
  );
}

/** Inside /tls's first-flight panel, once its sizes are made: the handshakes that another group measured over the same key exchange. */
export default function PublishedFlights({ group, made }: { group: string; made: Made[] }) {
  const cells = flightsOver(group), rows = cells.flatMap((c) => {
    const m = made.find((r) => r.set === c.signed);
    return m ? [{ ...c, name: `${c.signed}${c.certificates === 2 ? ", intermediate too" : ""}`, here: m.records[c.certificates - 1], messages: m.messages[c.certificates - 1], clientHello: m.clientHello, there: c.bytes }] : [];
  });
  if (!cells.length) return <p>Another group&apos;s measured handshakes stand here for x25519 and X25519MLKEM768: choose one of them above.</p>;
  if (!rows.length) return null;
  const classical = cells.find((c) => c.signed === "ECDSA P-256" && c.certificates === 2)!;
  return (
    <>
      <p style={{ color: colors.textPri, marginBottom: 4 }}>Beside handshakes that another group measured over {group}</p>
      <ScrollRegion aria-label="The answer's size here and as published"><div style={{ minWidth: 620 }}><Sizes rows={rows} limit={quicLimit(rows[0].clientHello)} /></div></ScrollRegion>
      <p style={{ marginTop: 0 }}>Hatched, this page&apos;s answer in TLS records; solid, the published one over TCP; dotted and dashed, what QUIC and TCP let the server send first.</p>
      <ScrollRegion aria-label="Round trips expected and published">
        <table style={{ borderCollapse: "collapse", minWidth: 600 }}>
          <thead>
            <tr><th style={{ ...cell, color: colors.textPri }} rowSpan={2} scope="col">Certificates</th><th style={{ ...cell, color: colors.textPri }} colSpan={2} scope="colgroup">Bytes</th>
              <th style={{ ...cell, color: colors.textPri }} colSpan={2} scope="colgroup">Round trips over TCP</th><th style={{ ...cell, color: colors.textPri }} colSpan={3} scope="colgroup">Round trips over QUIC</th></tr>
            <tr>{["here", "published", "from the limit", "measured", "from the limit", "ngtcp2", "OpenSSL"].map((h, i) => <th key={i} scope="col" style={{ ...cell, color: colors.textPri }}>{h}</th>)}</tr>
          </thead>
          <tbody>{rows.map((r) => (
            <tr key={r.name}><th scope="row" style={{ ...cell, fontWeight: 400 }}>{r.name}</th>
              {[withCommas(r.here), withCommas(r.there), tcpTrips(r.here), r.trips.tcp.toFixed(2), quicTrips(r.messages, r.clientHello), r.trips.ngtcp2.toFixed(2), r.trips.openssl.toFixed(2)].map((v, i) => <td key={i} style={cell}>{v}</td>)}</tr>))}
          </tbody>
        </table>
      </ScrollRegion>
      <p>
        Round trips run from the client&apos;s first packet to its Finished; over TCP one of them is TCP&apos;s own. An answer over the limit has to wait for the
        client once, which is one more. With ECDSA P-256 certificates, which this page does not make, they measured {classical.trips.tcp.toFixed(2)} over TCP
        and {classical.trips.ngtcp2.toFixed(2)} over QUIC. So on QUIC every ML-DSA certificate here costs a round trip, and on TCP only the longest answer does.
      </p>
      <p>
        Medians of {FLIGHTS.runs} handshakes on one laptop, with {FLIGHTS.rtt_ms} ms of added delay for a round trip, 50 Mbit/s and no loss: not a network, and no ML-DSA-87. It is the longest of their three delays; at 10 ms the time of computing counts for up to 0.6 of a round trip, and the added one is there too. The difference in
        bytes is their certificates, whose server&apos;s has two more extensions and whose names are shorter, and 22 bytes of OpenSSL&apos;s: its first cipher suite has a Finished 16 bytes longer, and it adds the 6-byte change_cipher_spec record. Data: {FLIGHTS.creators}, <a href={`https://doi.org/${FLIGHTS.doi}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>doi:{FLIGHTS.doi}</a> (2026), {FLIGHTS.licence}; medians are taken here. Their article is submitted, not yet published.
      </p>
    </>
  );
}
