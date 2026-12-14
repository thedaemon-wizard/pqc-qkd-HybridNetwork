import { useEffect, useMemo, useState } from "react";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import ScrollRegion from "../components/ScrollRegion";
import { colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";
import { matrixSummary, type InteropEntry, upstreamUrl } from "../lib/interop/interopMatrix";

/**
 * /interop: the comparisons this repository's CI makes between the labs' code and other implementations, as rows of
 * src/lib/interop/interopMatrix.json (each tied to its checklist rows, CI job and pinned version by
 * tests/test_interop_matrix_matches_the_repo.py). The data is loaded on its own chunk; nothing is fetched from
 * elsewhere. Checklist rows 7.30 and 4.4k.1.
 */

const LABS = ["/pki", "/ca", "/tls", "/pgp", "/dnssec", "/cv-qkd", "CBOM"] as const;
const DIRECTIONS = { both: "Both ways", "they read ours": "It reads the lab's output", "we read theirs": "The lab reads its output" } as const;
type Direction = keyof typeof DIRECTIONS;

const cell = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top" as const };
const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
const text = { fontSize: 12, color: colors.textSec };

export default function InteropMatrix() {
  const narrow = useNarrowLayout();
  const [entries, setEntries] = useState<InteropEntry[] | null>(null);
  const [lab, setLab] = useState<string>("all");
  const [direction, setDirection] = useState<string>("all");

  useEffect(() => {
    let live = true;
    void import("../lib/interop/interopMatrix.json").then((m) => { if (live) setEntries(m.default as InteropEntry[]); });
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

      <Panel title="The comparisons" style={{ marginBottom: 12 }}>
        <p aria-live="polite" style={{ ...text, marginTop: 0 }}>
          {summary ? `${summary.entries} comparisons with ${summary.implementations} implementations; ${summary.differences} known `
            + `differences, ${summary.upstream} of them linked to an upstream issue or fix. Showing ${shown.length}.` : "Loading the matrix."}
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
          <table style={{ borderCollapse: "collapse", ...text, width: "100%", minWidth: narrow ? 900 : undefined }}>
            <thead>
              <tr>{["Lab", "Implementation", "Topic", "Who reads whom", "What is checked", "Known differences", "Checklist", "CI job"]
                .map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {shown.map((e) => (
                <tr key={e.id}>
                  <td style={cell}>{e.lab}</td>
                  <td style={cell}><strong style={{ color: colors.textPri }}>{e.implementation}</strong><br />{e.version}{e.licence ? <><br />{e.licence}</> : null}</td>
                  <td style={cell}>{e.topic}</td>
                  <td style={cell}>{DIRECTIONS[e.direction as Direction] ?? e.direction}</td>
                  <td style={cell}>{e.what_is_checked}</td>
                  <td style={cell}>
                    {e.known_differences.length ? (
                      <ul style={{ margin: 0, paddingLeft: 16 }}>
                        {e.known_differences.map((k, i) => (
                          <li key={i}>{k.summary}{k.upstream ? <> (<a href={upstreamUrl(k.upstream)} target="_blank" rel="noopener noreferrer">{k.upstream}</a>)</> : null}</li>
                        ))}
                      </ul>
                    ) : "none named"}
                  </td>
                  <td style={cell}>{e.checklist_rows.join(", ")}</td>
                  <td style={cell}><code>{e.ci_job}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>

      <p style={{ fontSize: 12, color: colors.textMute }}>
        The data is <code>src/lib/interop/interopMatrix.json</code>; a test holds each row to the checklist rows, CI jobs and
        steps, and pinned versions it names (checklist row 7.30). Versions that CI does not pin are named as such, and an
        upstream reference appears only where the repository names one.
      </p>
    </div>
  );
}
