import { useMemo, useState } from "react";
import { Link } from "react-router";
import FlowFigureSvg from "./FlowFigureSvg";
import PairsTable, { TONE } from "./PairsTable";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import { colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import { verdict } from "../lib/tls/serverCertificates";
import { isPostQuantum, libraryHasKem, meaning, programMeaning, PROGRAMS, PROTOCOLS, ROLES, serverMeaning, SERVERS, SHIPPED, shippedFigure, shippedSteps, SYSTEMS, taken, type Program, type Server, type ShippedStep, type System } from "../lib/tls/shippedPairs";

export const SHIPPED_PAIRS_SVG_ID = "tls-shipped-lists";
const RED_HAT = "https://www.redhat.com/en/blog/post-quantum-cryptography-red-hat-enterprise-linux-10", RED_HAT_9 = "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.7_release_notes/new-features";
const ORACLE = "https://blogs.oracle.com/java/post-quantum-cryptography-in-long-term-support-jdk-releases", AZUL = "https://docs.azul.com/core/release-notes";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const;
const link = { color: colors.accent } as const;
const { systems, pairs, programs, servers } = SHIPPED;
const names = (list: readonly string[]) => (list.length < 2 ? list.join() : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`);
const plain = SYSTEMS.filter((n) => !systems[n].set), kem = plain.filter((n) => systems[n].tls_groups.some(isPostQuantum)), unused = plain.filter((n) => systems[n].has_pq_policy && !kem.includes(n));
const only = (family: RegExp) => plain.filter((n) => { const own = systems[n].ssh_client.filter(isPostQuantum); return own.length > 0 && own.every((m) => family.test(m)); });
const inRoles = (n: Program) => ROLES.filter((r) => isPostQuantum(programs[n][r])).length, old = PROGRAMS.filter((n) => inRoles(n) === 0), half = PROGRAMS.filter((n) => inRoles(n) === 1), RUNTIMES = ["None", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight"][new Set(PROGRAMS.map((n) => n.replace(/ \d+(\.\d+)*$/, ""))).size];
const classical = SERVERS.filter((n) => !isPostQuantum(servers[n].tls)), without = (own: boolean) => names(classical.filter((n) => libraryHasKem(n) === own)), added = SERVERS.find((n) => servers[n].set)!;
const serverRow = (n: Server) => `${n}: ${servers[n].version}, ${servers[n].library}${servers[n].through ? ` through ${servers[n].through}` : ""}`;
const warned = [...new Set(pairs.filter((p) => p.ssh_warned).map((p) => p.client))];

export function ShippedPairsFigure({ client, server, step, playing }: { client: System; server: System; step: ShippedStep | null; playing: boolean }) {
  return <FlowFigureSvg id={SHIPPED_PAIRS_SVG_ID} figure={shippedFigure(client, server, step)} lights={step?.lights ?? []} playing={playing} lines={{}} caption={`Two Linux systems' key exchange, measured ${SHIPPED.measured}, not a simulation`}
                        label={`${client}'s methods on the left and ${server}'s on the right, for TLS 1.3 above and SSH below: the post-quantum ones and the first classical one, each with its place in the list. ${step ? `${step.label}. ${step.text}` : "Nothing is chosen yet."}`} />;
}

/** `/tls`, tab "Linux as shipped": which key exchange two Linux systems use with each other, for every pair of the record (checklist row 4.4m.3). */
export default function ShippedPairsPanel() {
  const [client, setClient] = useState<System>("Ubuntu 22.04"), [server, setServer] = useState<System>("Debian 13");
  const steps = useMemo(() => shippedSteps(client, server), [client, server]);
  const { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const choose = (who: string, value: System, set: (s: System) => void) => (
    <div style={{ ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", minWidth: 0 }}><span aria-hidden="true">{who}</span>
      <select aria-label={who} value={value} onChange={(e) => set(e.target.value as System)} style={{ minWidth: 0, maxWidth: "100%" }}>{SYSTEMS.map((s) => <option key={s} value={s}>{s}</option>)}</select>
      <span>{systems[value].system.replace(/ \(.*\)$/, "")}, OpenSSL {systems[value].openssl}, OpenSSH {systems[value].openssh}</span></div>);
  return (
    <Panel title="Two Linux systems as shipped: is the key exchange post-quantum?" style={{ marginBottom: 12 }}>
      <p style={text}>
        Machines are upgraded one at a time, so an old system talks to a new one for a while. Here are {plain.length} Linux releases with the settings they come with, one of them a second time with its own post-quantum policy switched on,
        and the key exchange that each of the {pairs.length} pairs used: <code>openssl s_client</code> to <code>openssl s_server</code> over TLS 1.3, and <code>ssh</code> to <code>sshd</code>. TLS used ML-KEM
        in {pairs.filter((p) => isPostQuantum(p.tls)).length} of them, and SSH a post-quantum method in {pairs.filter((p) => isPostQuantum(p.ssh)).length}. A record of measurements, not a simulation: measured on {SHIPPED.measured} in the distributors&apos;
        container images. A job measures it again every week, and stops with an error if a pair has changed.
      </p>
      <div style={{ display: "flex", gap: "0 24px", flexWrap: "wrap" }}>{choose("The client runs", client, setClient)}{choose("The server runs", server, setServer)}</div>
      <div aria-live="polite" data-testid="shipped-pair">
        {PROTOCOLS.map((p) => { const says = meaning(p, client, server); return (
          <p key={p} style={{ ...text, fontSize: 13, color: colors.textPri, borderLeft: `4px solid ${TONE[says.tone]}`, paddingLeft: 10, overflowWrap: "anywhere" }}>
            <b>{p}: {taken(p, client, server)}, {says.tone === "good" ? "post-quantum" : "not post-quantum"}.</b> {says.text}</p>); })}
      </div>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the choice" />
      <ScrollRegion aria-label="The two systems' lists, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX }}><ShippedPairsFigure client={client} server={server} step={state.cursor < 0 ? null : steps[state.cursor]} playing={state.playing} /></div>
      </ScrollRegion>
      <p style={{ ...text, color: colors.textMute, margin: "4px 0 8px" }}>A full border is a post-quantum method, a broken border a classical one, and the number is its place in the list; classical methods after the first are left out. The line between the lists is full and green where the server has the method, and broken and red where it does not.</p>
      {PROTOCOLS.map((p) => <PairsTable key={p} label={`Every pair, ${p}`} caption={`${p}: the client by row, the server by column. The pair chosen above is framed.`} corner="Client" rows={SYSTEMS} columns={SYSTEMS} chosen={[client, server]} word={(a, b) => meaning(p, a, b)} minCell={76} />)}
      <PairsTable label="Language runtimes with a TLS library of their own" caption={`TLS 1.3, language runtimes with a TLS library of their own, each from its official container image: what each uses with ${SHIPPED.reference}'s openssl, which has ML-KEM.`} corner="Runtime" rows={PROGRAMS.map((n) => `${n}: ${programs[n].version}`)}
                  columns={["as the client", "as the server"]} word={(row, column) => programMeaning(row.split(": ")[0] as Program, column === "as the client" ? "client" : "server")} />
      <PairsTable label="Servers from their official images" caption={`TLS 1.3, web servers, databases and brokers, each from its official container image with a port and a certificate added, or with one that it makes itself: what each uses with ${SHIPPED.reference}'s openssl. Beside its version, the TLS library in the image. A name without a number is the newest image. What the ML-DSA column means is at the end of this tab.`} corner="Server" rows={SERVERS.map(serverRow)}
                  columns={["key exchange", "ML-DSA certificate"]} word={(row, column) => (column === "key exchange" ? serverMeaning : verdict)(row.split(": ")[0] as Server)} />
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>TLS uses ML-KEM where both ends have it switched on. As shipped, {names(kem)} do.</li>
        <li>{names(unused)} have an OpenSSL with ML-KEM, and their system-wide policy leaves it out, for SSH too. They come with a policy module that adds it (<a href={RED_HAT_9} target="_blank" rel="noreferrer" style={link}>Red Hat on RHEL 9.7</a>): <code>update-crypto-policies --set DEFAULT:PQ</code>, and then a restart. The
          command replaces the policy that is set, which <code>update-crypto-policies --show</code> prints; where it is missing, the package is <code>crypto-policies-scripts</code>. The tables have RHEL 9 with it and without.</li>
        <li>The record is of the releases named beside the choice. An older minor release can differ: RHEL 9.6 has OpenSSL 3.2 and no such policy, and in RHEL 10.0 ML-KEM was a technology preview, in packages to be added (<a href={RED_HAT} target="_blank" rel="noreferrer" style={link}>Red Hat</a>).</li>
        <li>In SSH the client&apos;s order decides (RFC 4253, section 7.1). Ubuntu 22.04&apos;s client has a post-quantum method, in the sixth place after five classical ones, and never uses it.</li>
        <li>An end that has only NTRU Prime and one that has only ML-KEM share no post-quantum method, and SSH falls back to a classical one. {names(only(/sntrup/))} have only the first, {names(only(/mlkem/))} only the second.</li>
        <li>Every pair connected, and most say nothing of it: only the ssh of {names(warned)} warned that an exchange was not post-quantum. <code>ssh -v</code> names the method in its line <code>kex: algorithm</code>, and <code>openssl s_client</code>
          {" "}the group in <code>Negotiated TLS1.3 group</code> or <code>Peer Temp Key</code> (<code>Server Temp Key</code> in OpenSSL 3.0).</li>
        <li>A mismatch shows at the start and not later, as it can <Link to="/vpn" style={link}>in a VPN</Link>: every SSH session here renewed its keys at least once and stayed on its method, and TLS 1.3 derives its later keys from the first ones (RFC 9846, section 7.2).</li>
        <li>What the post-quantum method protects is what somebody records today, to read it later. Who the other end is still rests on classical certificates and host keys.</li>
        <li>The nginx, Apache, curl and Python of all these systems, with the configuration they come with, used what the system&apos;s openssl uses.</li>
        <li>Language runtimes bring a TLS library of their own. {RUNTIMES} were tried, in {PROGRAMS.length} versions, each from its official container image. {names(old)} are without ML-KEM. {names(half)} takes it only as the client: as the server it goes by its own order, which has x25519 first. The others have it switched on.</li>
        <li>That holds for these versions and builds. Java 25 before 25.0.5, Node.js 22 before 22.20 and 24 before 24.5, and a Go program whose <code>go.mod</code> says <code>go 1.23</code> or lower go without. The Node.js packages of Red Hat and Debian use the system&apos;s OpenSSL, and Erlang/OTP takes ML-KEM from the OpenSSL beside it.</li>
        <li>An application that uses the TLS of Java 17 or 21 in these builds, Eclipse Temurin&apos;s, stays classical on every system above. Oracle plans ML-KEM for JDK 21 and 17 in the first half of 2027 (<a href={ORACLE} target="_blank" rel="noreferrer" style={link}>Oracle, 6 August 2026</a>), and Azul&apos;s builds for its
          subscribers have had it since 8 December 2026 (<a href={AZUL} target="_blank" rel="noreferrer" style={link}>Azul&apos;s release notes</a>).</li>
        <li>A server can leave out what its library has. The library in the images of {without(true)} has ML-KEM, and as they come these servers do not use it. PostgreSQL 18 and 19 have a list of their own, <code>ssl_groups</code>, and with ML-KEM on it the table has 19 using it: <code>{servers[added].set}</code>. PostgreSQL 17&apos;s setting takes one curve.</li>
        <li>Of the others, {without(false)} have a library without ML-KEM. The newest image is not every image: a database of an older release can be classical where the newest is not.</li>
        <li>Another project, measuring on its own, says the same about the TLS of all these systems, of the runtimes as clients, and of the servers except Tomcat and Mosquitto, which it does not have, with Rocky Linux in the place of RHEL: the <a href="https://postquantumindex.org/" target="_blank" rel="noreferrer" style={link}>Post-Quantum Index</a>, read on 31 December 2026. It covers many more
          products, each against a server or a client of its own.</li>
        <li>A browser can have a list of its own too. A list written by hand stays when the system is upgraded, and then leaves ML-KEM out. An installed system can differ from its container image.</li>
      </ul>
    </Panel>
  );
}
