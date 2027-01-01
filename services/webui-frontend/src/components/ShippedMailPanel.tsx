import { useMemo, useState } from "react";
import FlowFigureSvg from "./FlowFigureSvg";
import PairsTable, { TONE } from "./PairsTable";
import Panel from "./Panel";
import ReplayControls from "./replay/ReplayControls";
import { useReplay } from "./replay/useReplay";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import { FIGURE_MIN_PX } from "../lib/layout";
import { ENDS, hopHasKem, MAIL, MAIL_COLUMNS, mailFigure, mailSteps, mailWord, POSTFIX_SET, programOf, PROGRAMS, READ_ON, READERS, readHasKem, READINGS, readWord, serverOf, type End, type Reading } from "../lib/tls/shippedMail";
import { isPostQuantum, SHIPPED, SYSTEMS } from "../lib/tls/shippedPairs";

export const SHIPPED_MAIL_SVG_ID = "tls-shipped-mail";
const text = { fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "0 0 8px" } as const, link = { color: colors.accent } as const;
/** "RHEL 9, DEFAULT:PQ" within a list of names. */
const inList = (s: string) => s.replace(", ", " with ");
const names = (list: readonly string[]) => (list.length < 2 ? list.join() : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`);
const postfix = SYSTEMS.map((s) => ({ s, p: MAIL[s].Postfix!, web: isPostQuantum(SHIPPED.systems[s].programs.nginx.tls) }));
const behind = postfix.filter(({ p, web }) => web && !isPostQuantum(p.receives)), fixed = behind.filter(({ p }) => p.added), stuck = behind.filter(({ p }) => !p.added);
const gnutls = SYSTEMS.filter((s) => MAIL[s].Exim?.library?.startsWith("GnuTLS"));
/** The systems whose own openssl has no ML-KEM and whose Thunderbird does. */
const ahead = READ_ON.filter((s) => READERS[s].Thunderbird && isPostQuantum(READERS[s].Thunderbird!.tls) && !isPostQuantum(SHIPPED.systems[s].programs.curl.tls));
const mutt = READ_ON.filter((s) => READERS[s].Mutt && !isPostQuantum(READERS[s].Mutt!.tls));

/** `/tls`, tab "Linux as shipped": what the mail servers that the systems package use on the way of a mail (checklist row 4.4m.6). */
export default function ShippedMailPanel() {
  const [from, setFrom] = useState<End>("Debian 13, Postfix"), [to, setTo] = useState<End>("Ubuntu 26.04, Postfix"), [by, setBy] = useState<Reading>("Debian 12, Thunderbird");
  const steps = useMemo(() => mailSteps(from, to, by), [from, to, by]), { state, dispatch, stepMs, setStepMs } = useReplay(steps);
  const kem = hopHasKem(from, to), read = readHasKem(to, by), figure = mailFigure(from, to, by), step = state.cursor < 0 ? null : steps[state.cursor];
  const choose = (who: string, value: End, set: (e: End) => void) => <div style={{ ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", minWidth: 0 }}><span aria-hidden="true">{who}</span>
    <select aria-label={who} value={value} onChange={(e) => set(e.target.value as End)} style={{ minWidth: 0, maxWidth: "100%" }}>{ENDS.map((e) => <option key={e} value={e}>{e} {serverOf(e).version}</option>)}</select></div>;
  return (
    <Panel title="Mail servers as shipped: is a mail on its way post-quantum?" style={{ marginBottom: 12 }}>
      <p style={text}>
        A mail goes from the sender&apos;s server to the receiver&apos;s, and from there to its reader, and each way has a TLS of its own. Here are the mail servers that the same systems package, with a certificate and TLS switched on: Postfix otherwise as it comes, Exim and Dovecot with a short configuration that names no group.
        A record of measurements, not a simulation: each server was asked, and its offer read, on {SHIPPED.measured}; a hop between two of them follows from the two.
      </p>
      <div style={{ display: "flex", gap: "0 24px", flexWrap: "wrap" }}>{choose("The sender's server", from, setFrom)}{choose("The receiver's server", to, setTo)}
        <div style={{ ...text, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", minWidth: 0 }}><span aria-hidden="true">The reader&apos;s program</span>
          <select aria-label="The reader's program" value={by} onChange={(e) => setBy(e.target.value as Reading)} style={{ minWidth: 0, maxWidth: "100%" }}>{READINGS.map((r) => <option key={r} value={r}>{r} {programOf(r).version}</option>)}</select></div></div>
      <p aria-live="polite" data-testid="shipped-mail" style={{ ...text, fontSize: 13, color: colors.textPri, borderLeft: `4px solid ${TONE[kem ? "good" : "bad"]}`, paddingLeft: 10 }}>
        <b>From server to server: {kem ? "ML-KEM, post-quantum" : "classical, not post-quantum"}.</b> {steps.find((s) => s.label === "The hop")!.text}{" "}
        <b>To the reader: {read === null ? "not measured" : read ? "ML-KEM, post-quantum" : "classical, not post-quantum"}.</b></p>
      <ReplayControls steps={steps} state={state} dispatch={dispatch} stepMs={stepMs} setStepMs={setStepMs} what="the way of the mail" />
      <ScrollRegion aria-label="The way of the mail, drawn">
        <div style={{ minWidth: FIGURE_MIN_PX }}><FlowFigureSvg id={SHIPPED_MAIL_SVG_ID} figure={figure} lights={step?.lights ?? []} playing={state.playing} lines={{}} caption={`The way of a mail, from servers measured ${SHIPPED.measured}, not a simulation`}
          label={`From ${from} to ${to}, read with ${by}: ${kem ? "ML-KEM" : "a classical key"} between the servers. ${steps.at(-1)!.text} ${step ? `${step.label}. ${step.text}` : "No step is shown yet."}`} /></div>
      </ScrollRegion>
      <p style={{ ...text, color: colors.textMute, margin: "4px 0 8px" }}>A full green line is post-quantum, a broken red one classical.</p>
      <PairsTable label="Every mail server" caption="TLS 1.3 with a partner that has ML-KEM: what each server uses when it sends a mail, when it receives one, and when a mail is read from it." corner="System" rows={SYSTEMS} columns={Object.keys(MAIL_COLUMNS) as (keyof typeof MAIL_COLUMNS)[]}
                  word={(system, column) => mailWord(MAIL_COLUMNS[column](MAIL[system]))} minCell={76} />
      <PairsTable label="Every program that reads mail" caption="The programs with which a mail is read, where the system packages them, with an IMAP server that has ML-KEM." corner="Reader's system" rows={READ_ON} columns={PROGRAMS} word={(system, program) => readWord(READERS[system][program])} minCell={76} />
      <ul style={{ ...text, paddingLeft: 18 }}>
        <li>On {names(behind.map(({ s }) => inList(s)))} the web servers use ML-KEM and Postfix does not: it has a list of groups of its own, <code>tls_eecdh_auto_curves</code>, and by default ML-KEM is on it only from version 3.11.</li>
        <li>On {names(fixed.map(({ s }) => s))}, with Postfix 3.10, one setting, which is the default of 3.11, puts it there for mail that comes and mail that goes, where the other server has it too: <code>postconf -e &apos;{POSTFIX_SET}&apos;</code>, and a restart. Do not use it
          on {names(stuck.map(({ s, p }) => `${inList(s)} (Postfix ${p.version})`))}: a Postfix before 3.10 does not know such names, and 3.8.5 was left without elliptic curves.</li>
        <li>Postfix 3.11 has ML-KEM first by default. It sends the key share of X25519 alone, because of networks that mishandle a longer first message (<a href="https://www.postfix.org/announcements/postfix-3.11.0.html" target="_blank" rel="noreferrer" style={link}>its announcement</a>), so a receiver has to ask for the other.</li>
        <li>The Exim of {names(gnutls)} is built with GnuTLS, in versions that do not offer ML-KEM. Fedora&apos;s and openSUSE&apos;s is built with OpenSSL.</li>
        <li>Dovecot, from which the reader&apos;s program fetches the mail, uses what the system&apos;s openssl uses, and so do fetchmail and isync. Thunderbird uses NSS and not the system&apos;s openssl, and has ML-KEM on {names(ahead)} too, whose openssl has none. Mutt and NeoMutt are built with GnuTLS, and are classical on {names(mutt)}.</li>
        <li>Another group offered ML-KEM first to the mail servers of the internet, at their IPv4 addresses, on 1 November 2026: of those with TLS 1.3, 8.93 % chose it, and none of the 204 that called themselves Ubuntu&apos;s Exim 4.99.1 (Arifin and Chung, <a href="https://arxiv.org/abs/2612.10319v1" target="_blank" rel="noreferrer" style={link}>arXiv:2612.10319v1</a>).</li>
        <li>A third group built Exim 4.100.1 and Postfix 3.11.7 with OpenSSL 3.5.5 and left their settings as they are. Both used ML-KEM for mail that came. For mail that went Exim used it too, and Postfix did not: it sent the share of X25519 alone, and their receiver took that one (Park <i>et al.</i>, <a href="https://arxiv.org/abs/2610.36145v2" target="_blank" rel="noreferrer" style={link}>arXiv:2610.36145v2</a>, Table 9). So a mail can travel under a classical key although both servers have ML-KEM.</li>
        <li>TLS between mail servers is opportunistic: a sender that finds none sends in clear, unless a policy such as DANE or MTA-STS forbids it. Without one, ML-KEM protects against somebody who records the traffic, not against one who can change it. And TLS covers the way alone: on every server the mail can be read, if it is not itself encrypted.</li>
      </ul>
    </Panel>
  );
}
