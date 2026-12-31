import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import ExportToolbar from "../components/ExportToolbar";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import ScrollRegion from "../components/ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import { differencesLine, matrixSummary, shortVersion, type InteropEntry, upstreamUrl } from "../lib/interop/interopMatrix";

/**
 * /interop: the comparisons this repository's CI makes between the labs' code and other implementations, as rows of
 * src/lib/interop/interopMatrix.json (each tied to its checklist rows, CI job and pinned version by
 * tests/test_interop_matrix_matches_the_repo.py). The data is loaded on its own chunk; nothing is fetched from
 * elsewhere. Checklist rows 7.30 and 4.4k.1.
 */

const LABS = ["/pki", "/ca", "/tls", "/pgp", "/dnssec", "/cv-qkd", "CBOM"] as const;
const DIRECTIONS = { both: "Both ways", "they read ours": "It reads the lab's output", "we read theirs": "The lab reads its output" } as const;
type Direction = keyof typeof DIRECTIONS;

const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const text = { fontSize: 12, color: colors.textSec };
/** The columns' share of the width: fixed, so that opening a row gives its text room and moves no other column. */
const COLUMNS = { Lab: "7%", Implementation: "19%", Topic: "32%", "Who reads whom": "10%", "Checks and differences": "32%" };

export default function InteropMatrix() {
  const narrow = useNarrowLayout();
  const [entries, setEntries] = useState<InteropEntry[] | null>(null);
  const [missing, setMissing] = useState(false);
  const [lab, setLab] = useState<string>("all");
  const [direction, setDirection] = useState<string>("all");

  useEffect(() => {
    let live = true;
    void import("../lib/interop/interopMatrix.json").then((m) => { if (live) setEntries(m.default as InteropEntry[]); })
      .catch(() => { if (live) setMissing(true); });
    return () => { live = false; };
  }, []);

  const shown = useMemo(() => (entries ?? []).filter((e) => (lab === "all" || e.lab === lab) && (direction === "all" || e.direction === direction)),
    [entries, lab, direction]);
  const summary = entries ? matrixSummary(entries) : null;

  return (
    <div>
      <PageHeader
        title="Interop Matrix (what CI checks the labs against)"
        subtitle={<>The comparisons this repository&apos;s continuous integration makes between the labs&apos; code and other
          implementations, at the versions it pins: which side reads which side&apos;s output, what is checked, and where the
          two differ, with the upstream report where there is one. It is the repository&apos;s record of its own tests, not a
          certification of anything, and it says nothing about the other implementations beyond what was checked.</>}
      />

      {entries && (
        <div style={{ marginBottom: 12 }}>
          <ExportToolbar name="interop" animated={false} pngTargetSelector="#interop-matrix" jsonProvider={() => shown}
                         csvProvider={() => shown.map((e) => ({ lab: e.lab, implementation: e.implementation, version: e.version, topic: e.topic,
                           direction: e.direction, checked: e.what_is_checked, differences: e.known_differences.map((k) => k.summary).join(" | "),
                           upstream: e.known_differences.flatMap((k) => k.upstream ?? []).join(" "), checklist_rows: e.checklist_rows.join(" "),
                           ci_job: e.ci_job, licence: e.licence ?? "" }))} />
          <p style={{ fontSize: 12, color: colors.textMute, margin: "6px 0 0" }}>JSON and CSV save the rows shown below.</p>
        </div>
      )}

      <div id="interop-matrix">
      <Panel title="The comparisons" style={{ marginBottom: 12 }}>
        <p aria-live="polite" style={{ ...text, marginTop: 0 }}>
          {summary ? `${summary.entries} comparisons with ${summary.implementations} implementations and test suites; ${summary.differences} known `
            + `differences, ${summary.upstream} of them linked to an upstream issue or fix. Showing ${shown.length}. Open a row's `
            + "last cell for what is checked, the differences, the checklist rows, the CI job, and the version and licence in full." : missing ? "The matrix could not be loaded: reload the page to try again." : "Loading the matrix."}
        </p>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginBottom: 8 }}>
          <label style={{ ...text, display: "flex", gap: 4, alignItems: "center" }}>Lab
            <select aria-label="Lab" value={lab} onChange={(e) => setLab(e.target.value)}>
              <option value="all">All</option>
              {LABS.map((l) => <option key={l} value={l}>{l}</option>)}
            </select>
          </label>
          <label style={{ ...text, display: "flex", gap: 4, alignItems: "center" }}>Who reads whom
            <select aria-label="Who reads whom" value={direction} onChange={(e) => setDirection(e.target.value)}>
              <option value="all">All</option>
              {(Object.keys(DIRECTIONS) as Direction[]).map((d) => <option key={d} value={d}>{DIRECTIONS[d]}</option>)}
            </select>
          </label>
        </div>
        <ScrollRegion aria-label="The interop matrix">
          <table style={{ borderCollapse: "collapse", ...text, width: "100%", tableLayout: "fixed", overflowWrap: "anywhere", minWidth: narrow ? 720 : undefined }}>
            <thead>
              <tr>{Object.entries(COLUMNS).map(([h, width]) => <th key={h} style={{ ...head, width }}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {shown.map((e) => (
                <tr key={e.id}>
                  <td style={cell}>{e.lab}</td>
                  <td style={cell}><strong style={{ color: colors.textPri }}>{e.implementation}</strong><br />{shortVersion(e.version)}</td>
                  <td style={cell}>{e.topic}</td>
                  <td style={cell}>{DIRECTIONS[e.direction as Direction] ?? e.direction}</td>
                  <td style={cell}>
                    <details>
                      <summary style={{ cursor: "pointer" }}>{differencesLine(e)}</summary>
                      <p style={{ margin: "4px 0" }}>{e.what_is_checked}</p>
                      {e.known_differences.length > 0 && (
                        <ul style={{ margin: "4px 0", paddingLeft: 16 }}>
                          {e.known_differences.map((k, i) => (
                            <li key={i}>{k.summary}{k.upstream ? <> (<a href={upstreamUrl(k.upstream)} target="_blank" rel="noopener noreferrer">{k.upstream}</a>)</> : null}</li>
                          ))}
                        </ul>
                      )}
                      <p style={{ margin: "4px 0" }}>Checklist: {e.checklist_rows.join(", ")}. CI job: <code>{e.ci_job}</code>.</p>
                      <p style={{ margin: "4px 0" }}>Version: {e.version}{e.licence ? `. Licence: ${e.licence}` : ""}</p>
                    </details>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>
      </div>

      <Panel title="One end upgraded before the other" style={{ marginBottom: 12 }}>
        <p style={{ ...text, marginTop: 0 }}>
          The rows above compare the labs with one version of each implementation. CI also runs a few releases against
          each other, with neither end the labs&apos; code. Each pair starts fresh: no running connection is upgraded.
        </p>
        <ul style={{ ...text, margin: 0, paddingLeft: 18 }}>
          <li>
            <strong style={{ color: colors.textPri }}>IKEv2:</strong> strongSwan 6.1.0 and 6.2.0, each as initiator to the
            other, with ECP-256 and ML-KEM-768 (RFC 9370), certificates and no pre-shared key. Both directions take the
            hybrid and keep it through the rekeys of both kinds of SA (checklist row 2.20).
          </li>
          <li>
            <strong style={{ color: colors.textPri }}>TLS 1.3:</strong> Go 1.23.12, 1.24.13 and 1.27.5 and OpenSSL 3.5, each
            a client and a server with its defaults. Two ends that both have X25519MLKEM768 take it. Go 1.23 has only the
            draft X25519Kyber768Draft00, which Go 1.24 removed, so with any of the others the handshake completes with a
            classical group, and neither end reports an error. The same happens to Go 1.27.5 built in a module whose go
            line still says 1.23, which sets tlsmlkem=0 (checklist row 4.4g.53).
          </li>
          <li>
            <strong style={{ color: colors.textPri }}>SSH, and TLS 1.3 once more:</strong> ten Linux releases as shipped, each a
            client and a server. In SSH the client&apos;s order decides, so OpenSSH 8.9 always takes classical curve25519, and a
            later one a post-quantum hybrid where the server has the same one, unless its own system&apos;s policy leaves the hybrids out,
            as on RHEL 9 and Amazon Linux 2023.
            {" "}<Link to="/tls?tab=shipped" style={{ color: colors.accent }}>/tls has every pair</Link>, measured again each week (checklist
            row 4.4m.3).
          </li>
        </ul>
      </Panel>

      <p style={{ fontSize: 12, color: colors.textMute }}>
        The data is <code>src/lib/interop/interopMatrix.json</code>; a test holds each row to the checklist rows, CI jobs and
        steps, and pinned versions it names (checklist row 7.30). Versions that CI does not pin are named as such, and an
        upstream reference appears only where the repository names one.
      </p>
    </div>
  );
}
