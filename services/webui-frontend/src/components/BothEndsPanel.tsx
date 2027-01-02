import { useMemo, useState } from "react";
import ExportToolbar from "./ExportToolbar";
import PacketLanes, { COLOUR } from "./PacketLanes";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { replayLog } from "../lib/replay/replay";
import { connect, flightsOf, flightSteps, MEASURED, time, writes, type MeasuredLine } from "../lib/tls/bothEnds";
import { withCommas } from "../lib/tls/firstFlight";

/** /tls: a connection with a certificate from both ends over a slow line, packet by packet, calculated and measured (checklist rows 4.4g.60 and 4.4g.61). */
const FIGURE_ID = "tls-both-ends-svg";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6 } as const, field = { ...text, display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap", maxWidth: "100%" } as const;
const SIGNED = [...new Set(MEASURED.lines[0].cases.map((c) => c.signed))], GROUP = Object.fromEntries(MEASURED.lines[0].cases.map((c) => [c.signed, c.group]));
const nameOf = (l: MeasuredLine) => `${l.rtt_ms} ms there and back${l.rate_kbit ? `, ${l.rate_kbit >= 1000 ? `${l.rate_kbit / 1000} Mbit/s` : `${l.rate_kbit} kbit/s`}` : ""}${l.window === 10 ? "" : `, ${l.window} packets first`}`;
const KEY: readonly (readonly [string, string, boolean?])[] = [["TCP's opening", COLOUR.tcp], ["ClientHello", COLOUR.hello], ["the substation's certificate and signature", COLOUR.server], ["the control centre's", COLOUR.client], ["the first command and its answer", COLOUR.command, true]];

export default function BothEndsPanel() {
  const [signed, setSigned] = useState("ML-DSA-87"), [root, setRoot] = useState(false), [lineAt, setLine] = useState(0), [pieces, setPieces] = useState(true);
  const line = MEASURED.lines[lineAt], here = { rttMs: line.rtt_ms, kbit: line.rate_kbit, window: line.window, pieces }, flights = flightsOf({ signed, root });
  const run = useMemo(() => connect(flights, here), [signed, root, lineAt, pieces]), steps = useMemo(() => flightSteps(flights, here, run), [run]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps), measured = line.cases.find((c) => c.signed === signed && c.root === root && c.pieces === pieces)!;
  const rows = useMemo(() => line.cases.filter((c) => c.pieces === pieces).map((c) => ({ c, run: connect(flightsOf(c), { ...here, pieces: c.pieces }) })), [lineAt, pieces]), head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const answer = flights.server.reduce((a, b) => a + b, 0), parts = writes(flights.server), count = run.packets.filter((p) => p.kind === "server").length, waits = run.packets.some((p) => p.kind === "server" && p.round > 1);
  return (
    <Panel title="A certificate from both ends, over a slow line" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        A control centre and a substation of the power grid both show a certificate (IEC 62351-3), and the line between them can be slow. With ML-DSA each certificate and signature takes several packets, and TCP lets only some go before the other end
        has answered. Here such a connection is worked out from the sizes of its messages alone, and set beside the same one measured with OpenSSL.
      </p>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "8px 16px", marginBottom: 8 }}>
        <label style={field}>Signed with<select aria-label="Signed with, at both ends" value={signed} onChange={(e) => setSigned(e.target.value)}>{SIGNED.map((s) => <option key={s} value={s}>{s}, over {GROUP[s]}</option>)}</select></label>
        <label style={field}>Each end sends<select aria-label="Certificates that each end sends" value={String(root)} onChange={(e) => setRoot(e.target.value === "true")}><option value="false">its certificate alone</option><option value="true">its root&apos;s too</option></select></label>
        <label style={field}>Line<select aria-label="The slow line" value={lineAt} onChange={(e) => setLine(Number(e.target.value))} style={{ minWidth: 0, maxWidth: "100%" }}>{MEASURED.lines.map((l, i) => <option key={i} value={i}>{nameOf(l)}</option>)}</select></label>
        <label style={field}>A flight goes to TCP<select aria-label="How a flight goes to TCP" value={String(pieces)} onChange={(e) => setPieces(e.target.value === "true")}><option value="true">in pieces, as OpenSSL writes it</option><option value="false">in one piece</option></select></label>
      </div>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the connection" />
      <div style={{ maxWidth: 700 }}><PacketLanes id={FIGURE_ID} steps={steps} cursor={state.cursor} ends={["Control centre", "Substation"]} marks={[[run.setupMs, "connected"], [run.commandMs, "answered"]]}
                                              label={(shown) => `The packets between a control centre and a substation, time running down. ${shown}. Connected after ${time(run.setupMs)}, the first command answered after ${time(run.commandMs)}.`}
                                              what={[`Calculated: ${signed}, ${root ? "each certificate with its root" : "one certificate from each end"}`, `${nameOf(line)}${pieces ? "" : ", a flight in one piece"}`]} /></div>
      <p style={{ ...text, margin: "6px 0 0" }}>{KEY.map(([name, colour, dashed]) => <span key={name} style={{ marginRight: 14, display: "inline-block" }}><span aria-hidden style={{ display: "inline-block", width: 18, borderTop: `3px ${dashed ? "dashed" : "solid"} ${colour}`, verticalAlign: "middle", marginRight: 6 }} />{name}</span>)}</p>
      <p role="status" data-testid="both-ends-says" style={{ fontSize: 14, color: colors.textPri, lineHeight: 1.5, margin: "8px 0" }}>
        Calculated, the control centre is connected after {time(run.setupMs)} and has the answer to its first command after {time(run.commandMs)}. Measured, {time(measured.setup_ms)} and {time(measured.command_ms)}.
        The substation&apos;s {withCommas(answer)} bytes go to TCP in {parts.length === 1 || !pieces ? "one piece" : `${parts.length} pieces`} and leave in {count} packets{waits ? `, more than the ${line.window} that may go first: the rest waits for an answer` : `, and ${line.window} may go first`}.
      </p>
      <ScrollRegion aria-label="Every certificate on this line, calculated and measured">
        <table id="tls-both-ends-table" style={{ borderCollapse: "collapse", fontSize: 12, minWidth: 640 }}>
          <thead><tr>{["Signed with, and what each end sends", "Substation's packets", "Connected: calculated", "measured", "Command answered: calculated", "measured"].map((t, i) => <th key={i} scope="col" style={head}>{t}</th>)}</tr></thead>
          <tbody>{rows.map(({ c, run: r }) => {
            const chosen = c.signed === signed && c.root === root;
            return <tr key={`${c.signed}${c.root}`} style={chosen ? { background: colors.active } : undefined}><th scope="row" style={{ ...head, fontWeight: chosen ? 600 : 400 }}>{c.signed}, {c.root ? "its root's too" : "its certificate alone"}</th>{[String(r.packets.filter((p) => p.kind === "server").length), time(r.setupMs), time(c.setup_ms), time(r.commandMs), time(c.command_ms)].map((v, i) => <td key={i} style={{ ...cell, whiteSpace: "nowrap" }}>{v}</td>)}</tr>;
          })}</tbody>
        </table>
      </ScrollRegion>
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>OpenSSL collects its messages in a buffer of 4,096 bytes and writes that whenever it is full, so that a flight can be cut in more packets than its length needs. ML-DSA-87 with one certificate would just fit in the ten that may go first, and does not for
          that reason. Handed over in one piece it goes at once. nginx and HAProxy have code that enlarges the buffer, and it has had no effect since OpenSSL 1.1.0
          (<a href="https://github.com/nginx/nginx/commit/2db69fed2" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>nginx&apos;s own note</a> of 2017): with such a certificate both sent eleven packets in a trial on 2 January 2027. Linux&apos;s TCP_CORK helps if it is let go at the end of each flight; held longer, it delays the last packet.</li>
        <li>When an end has sent nothing for longer than its retransmission timeout, Linux takes back what its window had grown (RFC 5681, section 4.1). Where only two packets may go first, ML-DSA-87 with one certificate waits a round trip more for it; there the
          pause is longer by some milliseconds only.</li>
        <li>No time is fitted to a measurement. The ends&apos; own work, some milliseconds here, is not counted, no packet is lost, and acknowledgements are not drawn. The certificates are as small as can be: with the names and addresses of a real one a flight is longer. What TCP sends again on the slowest line, because the first answer takes longer than it waits, is left out too.</li>
        <li>F. Bohigas-Daranas <i>et al.</i> measured such a control link with IEC 60870-5-104 and OpenSSL 3.5.10 (<a href="https://arxiv.org/abs/2612.48965v1" target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:2612.48965v1</a>, submitted for review). They found the
          wait of ML-DSA-87 and that TCP_CORK takes it away. From the sizes that they give, this calculation comes within −4.1 % and +2.2 % of their times on four lines, and gives their round trips with other windows and with smaller packets, and the
          387 bytes that leave late in their Fig. 3. With two packets first, their TCP did not take its window back; the rule above is left out for that.</li>
        <li>Measured on {new Date(MEASURED.measured).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })} with {MEASURED.openssl} on Linux {MEASURED.kernel} between two containers on one machine, the delay and the rate added: not a network. Of {MEASURED.runs} runs the median one is shown. Revocation was not asked for, and certificates were not compressed.</li>
      </ul>
      <ExportToolbar name="tls-both-ends" pngTargetSelector={`#${FIGURE_ID}`} logProvider={() => replayLog("the connection", steps, state)}
                     jsonProvider={() => ({ model: "the connection is calculated from the sizes of its messages; the measured times are of OpenSSL between two containers", signed, group: GROUP[signed], root, line: nameOf(line), pieces, calculated: { setup_ms: run.setupMs, command_ms: run.commandMs }, measured, writes: pieces ? { server: parts, client: writes(flights.client) } : undefined, packets: run.packets })}
                     csvProvider={() => run.packets.map((p) => ({ from: p.from, kind: p.kind, burst: p.round, left_ms: p.left, arrived_ms: p.arrived, bytes: p.bytes, has_the_command: p.command || p.kind === "command" ? "yes" : "no" }))} />
    </Panel>
  );
}
