import { useState } from "react";
import { colors } from "../lib/commonStyles";
import { SET_NAMES } from "../lib/pki/build";
import { againstLimit, INITIAL_WINDOW, MEASURED_BYTES, messageBytes, quicLimit, recordBytes, REPORTED_BYTES, serverAnswers, withCommas } from "../lib/tls/firstFlight";
import type { GroupName } from "../lib/tls/hybrid";
import Panel from "./Panel";
import PublishedFlights from "./PublishedFlights";
import ScrollRegion from "./ScrollRegion";

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const text = { fontSize: 12, color: colors.textSec };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, textAlign: "left" as const, verticalAlign: "top" as const };

/** /tls: whether the server's answer with ML-DSA certificates fits in what TCP and QUIC let it send first. The sizes are made when it is opened; the round trips are another group's. */
export default function FirstFlightPanel({ group }: { group: GroupName }) {
  const [rows, setRows] = useState<{ set: string; clientHello: number; over: { name: string; sizes: number[]; limit: number }[] }[]>();
  // Nine ML-DSA keys and their signatures: not before a reader asks, and a set at a time, so the page is not held.
  const measure = async () => {
    for (const set of SET_NAMES) {
      const { alone, withIntermediate, clientHello } = serverAnswers(set, group, random);
      const ways = [alone, withIntermediate];
      setRows((r) => [...(r ?? []), { set, clientHello, over: [
        { name: "TCP", sizes: ways.map(recordBytes), limit: INITIAL_WINDOW },
        { name: "QUIC", sizes: ways.map(messageBytes), limit: quicLimit(clientHello) }] }]);
      await new Promise((r) => setTimeout(r));
    }
  };

  return (
    <Panel title="Does the server's answer fit in what TCP and QUIC let it send first?" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        At the start of a connection TCP lets a server send only so many bytes before the client has acknowledged any: the
        initial window. RFC 6928 section 2 sets its upper bound, {withCommas(INITIAL_WINDOW)} bytes where a segment carries
        1,460. The window is a setting of the server&apos;s host, so another server&apos;s may differ. Linux counts ten packets and not
        bytes, and OpenSSL can need more packets than the length alone: an answer a little below the bound can still have to wait,
        as the section after this one shows.
      </p>
      <p style={text}>
        QUIC, which carries HTTP/3, has a limit that is not a setting: until the server has confirmed the client&apos;s address,
        it may send at most three times the bytes it has received (RFC 9000 section 8.1). A client&apos;s first datagrams have at
        least 1,200 bytes each (section 14.1), so the limit is 3,600 bytes after one and 7,200 after two.
      </p>
      <details style={text} onToggle={(e) => { if (e.currentTarget.open && !rows) measure(); }}>
        <summary style={{ cursor: "pointer" }}>The size of the server&apos;s answer over {group}, for each ML-DSA parameter set</summary>
        {rows && (
          <ScrollRegion aria-label="The size of the server's answer" style={{ marginTop: 8 }}>
            <table style={{ borderCollapse: "collapse", width: "100%" }}>
              <thead><tr>{["Every key and signature", "Over", "The server sends its certificate alone", "It sends one intermediate CA certificate too"].map((h) => (
                <th key={h} style={{ ...cell, color: colors.textPri }}>{h}</th>))}</tr></thead>
              <tbody>
                {rows.flatMap(({ set, over }) => over.map(({ name, sizes, limit }, i) => (
                  <tr key={set + name}>
                    {i === 0 && <td style={cell} rowSpan={over.length}>{set}</td>}
                    <td style={cell}>{name}</td>
                    {sizes.map((n, j) => <td key={j} style={cell}>{withCommas(n)} bytes, {againstLimit(n, limit)}</td>)}
                  </tr>
                )))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
        {rows && (
          <p>
            Over {group} this page&apos;s ClientHello has {withCommas(rows[0].clientHello)} bytes, so a QUIC client
            sends {quicLimit(rows[0].clientHello) === 3600 ? "one datagram" : "two datagrams"} of 1,200 and the server may answer
            with {withCommas(quicLimit(rows[0].clientHello))} bytes. A client that sends larger datagrams raises that limit, and it
            ends once the server has confirmed the address.
          </p>
        )}
        {rows && <PublishedFlights group={group} made={rows.map(({ set, clientHello, over }) => ({ set, clientHello, records: over[0].sizes, messages: over[1].sizes }))} />}
        <p>
          Counted: ServerHello to Finished, as this page&apos;s code builds them with new keys and certificates. Over TCP each
          message is in a TLS record of its own, with the record&apos;s header and AES-128-GCM tag; QUIC has no TLS records. Not
          counted: TCP, UDP and IP headers, QUIC&apos;s packet headers and transport parameters, the 6-byte change_cipher_spec
          record that OpenSSL adds over TCP, Certificate Transparency timestamps, an OCSP response, session
          tickets, and what certificate compression (RFC 8879) would save. These certificates have short names and few
          extensions; a real one is larger. Given the same ones, OpenSSL 3.5 sends messages of the same lengths: row 4.4g.56.
        </p>
      </details>
      <p style={{ ...text, marginBottom: 0 }}>
        An external report that CRYPTREC published on 25 December 2026 (CRYPTREC-EX-3602-2026, section 8.3.3) measured TLS 1.3
        over ML-KEM-512, the server sending its certificate and one intermediate&apos;s. It counts, in both directions
        together, {withCommas(REPORTED_BYTES["ML-DSA-44"])} bytes with ML-DSA-44, {withCommas(REPORTED_BYTES["ML-DSA-65"])} with
        ML-DSA-65 and {withCommas(REPORTED_BYTES["ML-DSA-87"])} with ML-DSA-87, and its handshake time rose between ML-DSA-44
        and ML-DSA-65, which it puts down to the initial window. Those are its results, not reproduced here: this page makes
        sizes only, no times.
      </p>
      <p style={{ ...text, marginBottom: 0 }}>
        N. Fujie and S. Suzuki (arXiv:2612.40065v1, a preprint) counted what OpenSSL 3.6.5 sends as a server over
        X25519MLKEM768, again with one intermediate&apos;s certificate: {withCommas(MEASURED_BYTES["ML-DSA-44"])} bytes with
        ML-DSA-44, {withCommas(MEASURED_BYTES["ML-DSA-65"])} with ML-DSA-65 and {withCommas(MEASURED_BYTES["ML-DSA-87"])} with
        ML-DSA-87. Each is 67 bytes more than this page&apos;s figure for the same set, group and number of certificates.
      </p>
    </Panel>
  );
}
