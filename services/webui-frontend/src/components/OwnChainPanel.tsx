import { useState } from "react";
import Button from "./Button";
import { TONE } from "./PairsTable";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { downloadCSV } from "../lib/exporters";
import { ASK_FOR_ALL, EXAMPLE, HAS_PRIVATE_KEY, readOwnChain } from "../lib/tls/ownChain";
import { WORDS, worth } from "../lib/tls/opensslWords";
import { WEAK } from "../lib/tls/trustStores";

const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const, cell = { padding: "4px 8px", border: `1px solid ${colors.border}`, textAlign: "left", verticalAlign: "top" } as const;
/** An option of a command, which no line may cut after its hyphen: it is there to be copied. */
function Option({ text: t }: { text: string }) { const [name, ...rest] = t.split(" "); return <code><span style={{ whiteSpace: "nowrap" }}>{name}</span> {rest.join(" ")}</code>; }
const HEAD = ["", "Certificate of", "Signed by", "Key", "Ends on"];

/** `/tls`, tab "Linux as shipped": what a reader's own site sends, read in the browser: an authority with ECDSA P-256 among its certificates, and the key exchange (checklist rows 4.4m.11 and 4.4m.12). */
export default function OwnChainPanel() {
  const [pasted, setPasted] = useState(""), [r, setR] = useState(() => readOwnChain(""));
  const put = (t: string) => { const next = readOwnChain(t); setR(next); setPasted(next.refused === HAS_PRIVATE_KEY ? "" : t); };
  return (
    <Panel title="What does your own site send? Paste what openssl prints" style={{ marginBottom: 12 }}>
      <p style={text}>
        Paste what this command prints, or a file with the certificates: <code>echo Q | openssl s_client -connect NAME:443 -servername NAME -showcerts</code>. The text is read in this tab alone, and nothing is sent or kept. A text in which a private key is found is not read, and the box is emptied. It cannot find every one, and none in a PKCS #12 file (.p12, .pfx): paste certificates alone.
      </p>
      <textarea aria-label="Certificates of your site" placeholder="-----BEGIN CERTIFICATE-----" value={pasted} onChange={(e) => put(e.target.value)} rows={6} spellCheck={false} autoComplete="off"
                style={{ width: "100%", boxSizing: "border-box", fontFamily: "monospace", fontSize: 11, background: colors.panelDark, color: colors.textPri, border: `1px solid ${colors.border}`, borderRadius: 6, padding: 8, marginBottom: 8 }} />
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
        <Button onClick={() => put(EXAMPLE)}>Fill in an example</Button>
        <Button variant="secondary" onClick={() => put("")} disabled={!pasted}>Clear</Button>
        {/* Not the export bar of the other figures: that one can send a copy to the gallery that every visitor sees. */}
        <Button variant="secondary" onClick={() => void downloadCSV("tls-own-chain", r.links.map((x) => ({ ...x, keyExchange: r.exchange?.group ?? "" })))} disabled={!r.links.length}>Save as CSV</Button>
      </div>
      <div role="status" data-testid="own-chain" style={{ ...text, fontSize: 13, color: colors.textPri, borderLeft: `4px solid ${TONE[r.tone]}`, paddingLeft: 10 }}>
        <b style={{ color: colors.textSec }}>Certificates</b>
        {r.refused ? <p style={{ margin: 0 }}>{r.refused}</p> : r.says.map((x, i) => <p key={i} style={{ margin: "0 0 4px", fontWeight: i ? 400 : 700 }}>{x}</p>)}
      </div>
      {r.exchange && <p role="status" data-testid="own-exchange" style={{ ...text, fontSize: 13, color: colors.textPri, borderLeft: `4px solid ${TONE[r.exchange.tone]}`, paddingLeft: 10, marginTop: 10, overflowWrap: "anywhere" }}><b style={{ color: colors.textSec }}>Key exchange</b><br />{r.exchange.says.split(ASK_FOR_ALL).flatMap((x, i) => (i ? [<Option key={i} text={ASK_FOR_ALL} />, x] : [x]))}</p>}
      {r.links.length > 0 && <>
        <ScrollRegion aria-label="The pasted certificates">
          <table data-testid="own-links" style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textPri, margin: "10px 0" }}>
            <thead><tr>{HEAD.map((h) => <th key={h} scope="col" style={{ ...cell, fontWeight: h ? 700 : 400 }}>{h || "No."}</th>)}</tr></thead>
            <tbody>{r.links.map((x, i) => { const weak = x.authority && x.p256; return (
              <tr key={i}><td style={cell}>{i + 1}</td><td style={cell}>{x.name}{x.authority ? " (an authority)" : " (a server)"}</td><td style={cell}>{x.selfSigned ? "itself" : x.signedBy}</td>
                <td style={{ ...cell, color: weak ? TONE.bad : colors.textPri, fontWeight: weak ? 700 : 400 }}>{x.key}{weak ? ", of an authority" : ""}</td><td style={cell}>{x.ends}</td></tr>); })}</tbody>
          </table>
        </ScrollRegion>
      </>}
      <ul style={{ ...text, paddingLeft: 18, marginTop: 8 }}>
        <li>A browser can find another way to a root than the one that the server sends, and then judge otherwise. Only the browser itself can show what it will do.</li>
        <li>A server can have two chains, and sends one of them. Add <Option text="-sigalgs RSA+SHA256:rsa_pss_rsae_sha256" /> to the command to see the one with RSA. If that ends in a handshake failure, there is none. Add one option at a time.</li>
        <li>Names are compared, and no signature is checked. An authority that is not in the text is known by its name alone, and only if it is one of the {WEAK.length} of the figure above.</li>
      </ul>
      <p style={{ ...text, marginTop: 12 }}>
        What openssl writes depends on the machine that it runs on. This is what each of {Object.keys(WORDS.systems).length} wrote of the same server, which takes X25519MLKEM768, on {WORDS.measured}. Where the line says X25519, the server was not the reason. A job asks again every week.
      </p>
      <ScrollRegion aria-label="What openssl writes, by system">
        <table data-testid="openssl-words" style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textPri }}>
          <thead><tr>{["Asked on", "Its openssl", "The line", "What it means here"].map((h) => <th key={h} scope="col" style={{ ...cell, fontWeight: 700 }}>{h}</th>)}</tr></thead>
          <tbody>{Object.entries(WORDS.systems).map(([n, s]) => { const w = worth(s.writes), line = s.writes.find((x) => !x.startsWith("New, ")); return (
            <tr key={n}><th scope="row" style={{ ...cell, fontWeight: 400 }}>{n}</th><td style={{ ...cell, whiteSpace: "nowrap" }}>{s.openssl}</td><td style={cell}>{line ? <code>{line}</code> : "none"}</td><td style={{ ...cell, color: TONE[w.tone] }}>{w.says}</td></tr>); })}</tbody>
        </table>
      </ScrollRegion>
    </Panel>
  );
}
