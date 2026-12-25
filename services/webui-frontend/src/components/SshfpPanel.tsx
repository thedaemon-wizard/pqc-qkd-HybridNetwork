import { useMemo, useState } from "react";
import Button from "./Button";
import Panel from "./Panel";
import ScrollRegion from "./ScrollRegion";
import { colors } from "../lib/commonStyles";
import type { DnssecRun } from "../lib/dnssec/lab";
import {
  followSshfp, HOST_KEY_NAMES, makeHostKey, SSH_HOST, SSHFP_ALGORITHM, SSHFP_NUMBERS_EXPIRE, SSHFP_NUMBERS_REGISTERED, type HostKey,
} from "../lib/dnssec/sshfp";
import { useNarrowLayout } from "../lib/layout";
import { SSH_COMPOSITE_DRAFT, SSH_COMPOSITE_DRAFT_DATE } from "../lib/pki/drafts";
import type { SshCompositeName } from "../lib/pki/sshKeys";

/**
 * /dnssec's SSH host keys: the two SSHFP records www.lab.example. publishes, followed as an SSH client follows them, from
 * the host key a server offers to its SHA-256, the record, the record's RRSIG and the DS (lib/dnssec/sshfp.ts; checklist
 * rows 4.4j.12 to 4.4j.15). It reads the page's run, so a break of the zone's chain shows here too.
 */

const NARROW_TABLE_MIN_PX = 560;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export default function SshfpPanel({ run, hostKeys }: { run: DnssecRun; hostKeys: readonly HostKey[] }) {
  const narrow = useNarrowLayout();
  const [name, setName] = useState<SshCompositeName>(HOST_KEY_NAMES[0]);
  /** Another key of the same algorithm, as someone in the middle would offer; null while the host offers its own. */
  const [other, setOther] = useState<HostKey | null>(null);
  const offered = other ?? hostKeys.find((k) => k.name === name)!;
  const steps = useMemo(() => followSshfp(run, offered), [run, offered]);
  const refused = steps.find((s) => !s.ok);
  const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const text = { fontSize: 12, color: colors.textSec };
  return (
    <Panel title="SSH host keys in the zone (SSHFP)" style={{ marginBottom: 12 }}>
      <p style={{ ...text, marginTop: 0 }}>
        An SSH client meeting a host for the first time can look up the fingerprint of its host key in DNS (RFC 4255), and may trust
        it only if DNSSEC authenticates the record. {SSH_HOST} publishes two, one for each host key algorithm of {SSH_COMPOSITE_DRAFT}{" "}
        ({SSH_COMPOSITE_DRAFT_DATE}, an Internet-Draft), which pairs ML-DSA with a classical signature:{" "}
        {HOST_KEY_NAMES.map((n) => `${n} (algorithm ${SSHFP_ALGORITHM[n]})`).join(" and ")}. With a zone of algorithm 18, a post-quantum
        host key is vouched for by post-quantum signatures from the DS down.
      </p>
      <p style={{ ...text, color: colors.warn }}>
        The numbers 7 and 8 are provisional: IANA registered them as temporary on {SSHFP_NUMBERS_REGISTERED}, until {SSHFP_NUMBERS_EXPIRE},
        and they may change. No released OpenSSH supports them: 10.6p2, the latest release on 25 December 2026, has no SSHFP number for either
        key. Its development branch has had both since {SSHFP_NUMBERS_REGISTERED}.
      </p>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        <label style={{ ...text, display: "flex", gap: 6, alignItems: "center" }}>
          Host key
          <select aria-label="SSH host key algorithm" value={name}
                  onChange={(e) => { setName(e.target.value as SshCompositeName); setOther(null); }}>
            {HOST_KEY_NAMES.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
        <Button variant="secondary" onClick={() => setOther(makeHostKey(name, random))}>Offer another host key</Button>
        <Button variant="ghost" onClick={() => setOther(null)} disabled={!other}>Offer the host&apos;s own key</Button>
      </div>
      <ScrollRegion aria-label="The SSH client's steps, from the host key to the DS">
        <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%", minWidth: narrow ? NARROW_TABLE_MIN_PX : undefined }}>
          <thead><tr>{["Step", "What it checks", "Result"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
          <tbody data-sshfp-steps>
            {steps.map((s) => (
              <tr key={s.name}>
                <td style={cell}>{s.name}</td>
                <td style={{ ...cell, wordBreak: "break-word" }}>{s.how}</td>
                <td style={{ ...cell, wordBreak: "break-word" }}>
                  <span style={{ color: s.ok ? colors.success : colors.danger }}>{s.ok ? "passes" : "fails"}</span>: {s.note}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <p data-sshfp-verdict aria-live="polite" style={{ ...text, color: refused ? colors.danger : colors.success }}>
        {refused ? `The client must not trust this host key by its SSHFP record: it stops at "${refused.name}".`
          : "The client may trust this host key: the fingerprint is the zone's, signed down from the DS."}
      </p>
      <p style={{ ...text, color: colors.textMute, marginBottom: 0 }}>
        The host keys are made in this tab, their public halves kept until it closes. No SSH connection is modelled: the server&apos;s
        proof that it holds the key, a signature in the key exchange, is not made. The code gives the fingerprints of the draft&apos;s two
        example keys and verifies their example signatures, each half checked (row 4.4j.12). In CI, ssh-keygen -r of OpenSSH&apos;s
        development branch prints the same records for keys this code makes and for the draft&apos;s (row 4.4j.13), and BIND, ldns, dnspython,
        jdnssec-tools, miekg/dns and Knot DNS check the records&apos; signature in zones this code makes (row 4.4j.14).
      </p>
    </Panel>
  );
}
