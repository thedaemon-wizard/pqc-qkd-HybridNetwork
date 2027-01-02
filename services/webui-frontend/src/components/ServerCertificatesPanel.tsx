import { useMemo, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import PacketLanes, { COLOUR } from "./PacketLanes";
import PairsTable, { TONE } from "./PairsTable";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { colors } from "../lib/commonStyles";
import { replayLog } from "../lib/replay/replay";
import { MSS } from "../lib/tls/bothEnds";
import { answerWord, AUTHORITIES, CERTIFICATES, certificateSteps, CHECKERS, checkWord, CHOICES, clientWord, MAIL_CHOICES, says, SIGNATURES, takenBy, verdict, way, type Choice, type Signature } from "../lib/tls/serverCertificates";
import { SERVERS } from "../lib/tls/shippedPairs";

export const SERVER_CERTIFICATES_SVG_ID = "tls-server-certificates";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const, link = { color: colors.accent } as const, field = { ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", minWidth: 0 } as const;
const names = (list: readonly string[]) => (list.length < 2 ? list.join() : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`);
const { servers, openvpn, measured, delay_ms: RTT } = CERTIFICATES;
const day = new Date(measured).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const plain = SERVERS.filter((n) => !n.includes(",")), taken = plain.filter((n) => servers[n].takes), seed = taken.filter((n) => servers[n].needs?.includes("seed")), cut = SERVERS.filter((n) => servers[n].takes && way(n, "ML-DSA-87") === "cut").map((n) => n.replace(", ML-KEM added", " with ML-KEM"));
/** What they send would not fit in fewer packets. */
const full = taken.filter((n) => { const [trips, packets, , bytes] = servers[n].answers["ML-DSA-87"]!; return trips === 1 && packets === Math.ceil(bytes / MSS); });
/** With the smallest ML-DSA too. */
const held = [...new Set([...taken, ...MAIL_CHOICES].filter((n) => takenBy(n).takes && way(n, "ML-DSA-44") === "held").map((n) => n.replace(/^.*, /, "")))];
/** The runtimes that take the key from neither authority, and those that take it from one. */
const named = (want: (c: (typeof CHECKERS)[string]) => boolean) => names(Object.keys(CHECKERS).filter((n) => !n.endsWith("Python") && want(CHECKERS[n])).map((n) => n.replace(/: .*$/, "")));
const gnutls = MAIL_CHOICES.filter((n) => takenBy(n).library?.startsWith("GnuTLS")).map((n) => n.replace(/, .*$/, ""));
const HEAD = { takes: "takes ML-DSA-65", client: "then asked by" } as const, COLUMNS = [HEAD.takes, HEAD.client, ...SIGNATURES] as const;
const row = (n: Choice) => `${n}: ${takenBy(n).version}`, chosenOf = (r: string) => r.slice(0, r.lastIndexOf(": ")) as Choice;
const word = (r: string, column: (typeof COLUMNS)[number]) => (column === HEAD.takes ? verdict(chosenOf(r)) : column === HEAD.client ? clientWord(chosenOf(r)) : answerWord(chosenOf(r), column as Signature));

/** `/tls`, tab "Linux as shipped": which servers take a certificate signed with ML-DSA, and what its size costs on a slow line (checklist row 4.4m.8). */
export default function ServerCertificatesPanel() {
  const [server, setServer] = useState<Choice>("nginx"), [signed, setSigned] = useState<Signature>("ML-DSA-87");
  const t = takenBy(server), v = verdict(server), answer = t.answers[signed], steps = useMemo(() => (answer ? certificateSteps(server, signed) : []), [server, signed]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  return (
    <Panel title="Will a server take a post-quantum certificate?" style={{ marginBottom: 12 }}>
      <p style={text}>
        ML-KEM hides what is sent. Who the server is, its certificate says, and public authorities still sign that with RSA or ECDSA. Here the servers of the tables above, and OpenVPN, were given one signed with ML-DSA (FIPS 204) by an
        authority of the same kind, as somebody would with an authority of their own. A record of measurements, not a simulation: made on {day}, over a line that takes {RTT} ms there and back. A job measures it again every week.
      </p>
      <div style={{ display: "flex", gap: "0 24px", flexWrap: "wrap" }}>
        <div style={field}><span aria-hidden="true">Server</span><select aria-label="Server that is given the certificate" value={server} onChange={(e) => setServer(e.target.value as Choice)} style={{ minWidth: 0, maxWidth: "100%" }}>{CHOICES.map((n) => <option key={n} value={n}>{n} ({takenBy(n).version})</option>)}</select></div>
        <div style={field}><span aria-hidden="true">Certificate signed with</span><select aria-label="Certificate signed with" value={signed} onChange={(e) => setSigned(e.target.value as Signature)}>{SIGNATURES.map((s) => <option key={s} value={s}>{s}</option>)}</select></div>
      </div>
      <p aria-live="polite" data-testid="server-certificate" style={{ ...text, fontSize: 13, color: colors.textPri, borderLeft: `4px solid ${TONE[v.tone]}`, paddingLeft: 10 }}><b>{v.text}</b>{answer && ` With ${signed}: ${says(server, signed)}`}</p>
      {answer && <>
        <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the connection to the server" />
        <div style={{ maxWidth: 700 }}><PacketLanes id={SERVER_CERTIFICATES_SVG_ID} steps={steps} cursor={state.cursor} ends={["Client", "Server"]} marks={[[answer[0] * RTT, "connected"]]} H={400}
          label={(shown) => `The packets between a client and ${server} with a certificate signed with ${signed}, time running down. ${shown}. Connected after ${answer[0] * RTT} ms.`}
          what={[`${server}, ${signed}`, `Counted on ${day}, not a simulation`]} /></div>
        <p style={{ ...text, margin: "6px 0 8px" }}>{([["ClientHello", COLOUR.hello], ["the server's answer, with its certificate and signature", COLOUR.server]] as const).map(([name, colour]) => <span key={name} style={{ marginRight: 14, display: "inline-block" }}><span aria-hidden style={{ display: "inline-block", width: 18, borderTop: `3px solid ${colour}`, verticalAlign: "middle", marginRight: 6 }} />{name}</span>)}
          Before this come TCP&apos;s own opening and what PostgreSQL, MySQL and mail servers say before TLS. The ClientHello is drawn as one line, and acknowledgements are left out.</p>
      </>}
      <PairsTable label="Every server and a certificate with ML-DSA" caption={`Whether a server takes the certificate; the program that then checked it and made one request, with the setting it needs; and the round trips until a client is connected, for each signature.`} corner="Server given the certificate" rows={SERVERS.map(row)} columns={COLUMNS} word={word} minCell={76} />
      <PairsTable label="Every mail server and a certificate with ML-DSA" caption="The same for the mail servers that the systems package." corner="Mail server given the certificate" rows={MAIL_CHOICES.map(row)} columns={COLUMNS.filter((c) => c !== HEAD.client)} word={word} minCell={76} />
      <PairsTable label="OpenVPN with certificates at both ends" caption="OpenVPN over UDP, a certificate of the same kind at both ends, from the same authority: round trips from the client's first packet until it is connected." corner="OpenVPN on" rows={Object.keys(openvpn).map((n) => `${n}: ${openvpn[n].version}`)} columns={SIGNATURES}
                  word={(r, s) => ({ word: `${openvpn[r.split(": ")[0]].trips[s]} round trips`, tone: openvpn[r.split(": ")[0]].trips[s] > 3 ? "weak" : "good" })} minCell={76} />
      <PairsTable label="Every client and a certificate with ML-DSA" caption="Which clients can check it: each was given its authority's certificate alone, and met OpenSSL's server with a key of ML-DSA-65, whose certificate an authority had signed with ML-DSA-65 or with ECDSA P-384." corner="Client that checks the certificate" rows={Object.keys(CHECKERS)} columns={Object.keys(AUTHORITIES) as (keyof typeof AUTHORITIES)[]} word={checkWord} minCell={76} />
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li><b>Key files.</b> {names(seed)} take it once the key file holds the key&apos;s seed alone. OpenSSL writes the seed and the long form together, and Go refuses that. This makes the other kind: <code>openssl pkey -in tls.key -provparam ml-dsa.output_formats=seed-only -out seed.key</code></li>
        <li><b>PostgreSQL.</b> PostgreSQL shows the certificate, and a login with a password, checked with SCRAM as it comes, then ends with an error in psql, and in pg_dump and pg_basebackup: <code>could not find digest for NID UNDEF</code>. The login is bound to the connection with a hash of the certificate, of the kind that the authority&apos;s signature uses.
          ML-DSA names none, and RFC 5929 (section 4.1) leaves that case open. PostgreSQL&apos;s developers <a href="https://www.postgresql.org/message-id/flat/aPXtdOc0b7QWBVRZ%40paquier.xyz" target="_blank" rel="noreferrer" style={link}>discussed it in October 2025</a>, and their
          development branch has no answer to it yet (read on 2 January 2027). <code>channel_binding=disable</code> on the client&apos;s side lets the login through and gives that protection up; set <code>sslmode=verify-full</code> with it, as psql by itself checks no certificate. With an ML-DSA key whose certificate an ECDSA authority
          had signed, the login worked with <code>channel_binding=require</code>, in every version here.</li>
        <li><b>MySQL.</b> MySQL {servers.MySQL.version} needs <code>use_pqc_sign=ON</code> at the server, and its own client <code>--use-pqc-sign</code>; the admin port, the X Protocol and replication have switches of their own. MySQL 8.4 goes by the system-wide policy of its image, Oracle Linux 9, and serves the certificate where that allows ML-DSA.</li>
        <li><b>Not yet.</b> {named((c) => !c.from_mldsa && !c.from_ecdsa)} name no ML-DSA signature, and so Kafka, whose image has Java 25, cannot show one either. The Exim of {names(gnutls)} is built with a GnuTLS that cannot use the certificate.</li>
        <li><b>Go as a client.</b> Go 1.27.4 and 1.27.5 leave ML-DSA out of their list for certificates, because some middleboxes reject that list with it. OpenSSL&apos;s server keeps to the list and refuses. Caddy, a server in Go, showed the certificate all the same on 2 January 2027, and the client checked it. Go&apos;s developers
          plan to put ML-DSA back in 1.27.6 (<a href="https://go.dev/issue/84037" target="_blank" rel="noreferrer" style={link}>issue 84037</a>, read on 2 January 2027). In 1.27.5 <code>GODEBUG=tlsauth=pq</code> takes the certificate already, and no classical one any more.</li>
        <li><b>A mixed chain.</b> An ML-DSA key whose certificate is signed with ECDSA reaches those versions of Go too, and lets PostgreSQL&apos;s logins through. The signature on the server&apos;s own certificate decides both, and not the root&apos;s. It is a step on the way: the chain is no stronger than ECDSA. Take P-384 for it, as
          Chrome plans to stop trusting P-256 in the keys of public authorities on 15 March 2027 (<a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/" target="_blank" rel="noreferrer" style={link}>Google&apos;s post</a>, read on 2 January 2027).</li>
        <li><b>Eleven packets.</b> Linux sends ten packets before it hears back. ML-DSA-87 with a small certificate would fit in ten. {names(cut)} hand the answer to TCP as OpenSSL cuts it, which makes eleven, and the last one costs a round trip. {names(full)} fill their packets, and ten are enough.</li>
        <li><b>The last packet.</b> {names(held)} wait with every kind of ML-DSA: the last packet, which is not full, is held back until the ones before it are acknowledged (Nagle&apos;s algorithm). In Mosquitto <code>set_tcp_nodelay true</code> ends that: ML-DSA-65 then took one round trip, and ML-DSA-87 still two, as it is then cut in eleven packets.</li>
        <li><b>The authority&apos;s certificate.</b> Name the authority&apos;s certificate in the server&apos;s settings too, as for clients that show one, and OpenSSL sends it after the server&apos;s own. With MySQL and MariaDB (<code>ssl_ca</code>) ML-DSA-65 then takes {servers.MySQL.names_root![1]} packets in the place of {servers.MySQL.answers["ML-DSA-65"]![1]}, and {servers.MySQL.names_root![0]} round trips.
          PostgreSQL (<code>ssl_ca_file</code>), Redis (<code>tls-ca-cert-file</code>) and Mosquitto (<code>cafile</code>) send it too, and nginx does not. An intermediate certificate of the same kind adds about as much. OpenVPN&apos;s <code>ca</code> does it at both ends, in the table above already.</li>
        <li><b>Browsers.</b> Chrome 159 on Linux opened a page with each of the three, on a machine that trusts the authority. Firefox ESR 153.9 did not: it names no ML-DSA signature. The rules of the public authorities allow RSA and ECDSA keys only (<a href="https://cabforum.org/working-groups/server/baseline-requirements/requirements/" target="_blank" rel="noreferrer" style={link}>Baseline
          Requirements 2.3.2</a>, section 6.1.5, read on 2 January 2027), so this is for an authority of your own.</li>
        <li><b>Two certificates.</b> For clients old and new, nginx and Apache take two certificates in one server, each option written twice. nginx showed OpenSSL&apos;s client the one with ML-DSA, and Go 1.27.5, which names ML-DSA but not for certificates, the one with ECDSA. HAProxy 3.5.2, given both, chose ECDSA for either kind of client when it sent the server&apos;s name. While clients still take the ECDSA one, whoever can forge that can
          pose as the server.</li>
        <li><b>No hurry as with the keys.</b> A signature is checked while the connection is made: whoever breaks it later can read nothing of what was recorded. It has to be exchanged before somebody can forge it.</li>
        <li><b>Limits.</b> Containers on one machine, the delay added on the client&apos;s side, no packet lost; the figure draws half of the delay each way. The certificates are small and were not compressed. With longer names and a chain of authorities more servers need a second round trip.</li>
      </ul>
      <ExportToolbar name="tls-server-certificates" pngTargetSelector={answer ? `#${SERVER_CERTIFICATES_SVG_ID}` : undefined} logProvider={() => replayLog("the connection to the server", steps, state)}
                     jsonProvider={() => ({ model: "counted between containers, not a simulation", measured, round_trip_ms: RTT, server, signed, ...t, says: v.text })}
                     csvProvider={() => CHOICES.flatMap((n) => SIGNATURES.map((s) => { const a = takenBy(n).answers[s]; return { server: n, version: takenBy(n).version, certificate: s, taken: a ? "yes" : s === "ML-DSA-65" ? "no" : "not tried", says: verdict(n).text, round_trips: a?.[0], packets: a?.[1], in_the_first_round_trip: a?.[2], bytes: a?.[3] }; }))} />
    </Panel>
  );
}
