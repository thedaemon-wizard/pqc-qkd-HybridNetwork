import { useState } from "react";
import { colors } from "../lib/commonStyles";
import { SET_NAMES } from "../lib/pki/build";
import { againstWindow, INITIAL_WINDOW, recordBytes, REPORTED_BYTES, serverAnswers, withCommas } from "../lib/tls/firstFlight";
import type { GroupName } from "../lib/tls/hybrid";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const text = { fontSize: 12, color: colors.textSec };
const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, textAlign: "left" as const, verticalAlign: "top" as const };

/** /tls: whether the server's answer with ML-DSA certificates fits in TCP's initial window. Sizes only, made when it is opened. */
export default function FirstFlightPanel({ group }: { group: GroupName }) {
  const [rows, setRows] = useState<{ set: string; sizes: number[] }[]>();
  // Nine ML-DSA keys and their signatures: not before a reader asks, and a set at a time, so the page is not held.
  const measure = async () => {
    for (const set of SET_NAMES) {
      const { alone, withIntermediate } = serverAnswers(set, group, random);
      setRows((r) => [...(r ?? []), { set, sizes: [alone, withIntermediate].map(recordBytes) }]);
      await new Promise((r) => setTimeout(r));
    }
  };

  return (
    <Panel title="Does the server's answer fit in TCP's first window?" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        At the start of a connection TCP lets a server send only so many bytes before the client has acknowledged any: the
        initial window. RFC 6928 section 2 sets its upper bound, {withCommas(INITIAL_WINDOW)} bytes where a segment carries
        1,460. The window is a setting of the server&apos;s host, so another server&apos;s may differ.
      </p>
      <details style={text} onToggle={(e) => { if (e.currentTarget.open && !rows) measure(); }}>
        <summary style={{ cursor: "pointer" }}>The size of the server&apos;s answer over {group}, for each ML-DSA parameter set</summary>
        {rows && (
          <ScrollRegion aria-label="The size of the server's answer" style={{ marginTop: 8 }}>
            <table style={{ borderCollapse: "collapse", width: "100%" }}>
              <thead><tr>{["Every key and signature", "The server sends its certificate alone", "It sends one intermediate CA certificate too"].map((h) => (
                <th key={h} style={{ ...cell, color: colors.textPri }}>{h}</th>))}</tr></thead>
              <tbody>
                {rows.map(({ set, sizes }) => (
                  <tr key={set}>
                    <td style={cell}>{set}</td>
                    {sizes.map((n, i) => <td key={i} style={cell}>{withCommas(n)} bytes, {againstWindow(n)}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
        <p>
          Counted: ServerHello to Finished, as this page&apos;s code builds them with new keys and certificates, each message in
          a TLS record of its own, with the record&apos;s header and AES-128-GCM tag. Not counted: TCP and IP headers, the
          6-byte change_cipher_spec record that OpenSSL adds, Certificate Transparency timestamps, an OCSP response, session
          tickets, and what certificate compression (RFC 8879) would save. These certificates have short names and few
          extensions; a real one is larger. Given the same ones, OpenSSL 3.5 sends messages of the same lengths: row 4.4g.56.
        </p>
      </details>
      <p style={{ ...text, marginBottom: 0 }}>
        An external report that CRYPTREC published on 25 December 2026 (CRYPTREC-EX-3602-2026, section 8.3.3) measured TLS 1.3
        over ML-KEM-512, the server sending its certificate and one intermediate&apos;s. It counts, in both directions
        together, {withCommas(REPORTED_BYTES["ML-DSA-44"])} bytes with ML-DSA-44, {withCommas(REPORTED_BYTES["ML-DSA-65"])} with
        ML-DSA-65 and {withCommas(REPORTED_BYTES["ML-DSA-87"])} with ML-DSA-87, and its handshake time rose between ML-DSA-44
        and ML-DSA-65, which it puts down to the initial window. Those are its results, not reproduced here: this panel shows
        sizes only, no times.
      </p>
    </Panel>
  );
}
