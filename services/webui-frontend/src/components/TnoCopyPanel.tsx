import { useState } from "react";

import { colors } from "../lib/commonStyles";
import { NARROW_COLUMN, useNarrowLayout } from "../lib/layout";
import { COPIES, copyFor, fetchChecked, loadTnoModel, type LoadedModel, type TnoCopy } from "../lib/sim/tnoModel";
import type { Recheck } from "../lib/sim/tnoRecheck";
import type { RecheckReply, RecheckRequest } from "../lib/sim/tnoRecheck.worker";
import { estimate, inRange, RANGES, type RawInput, type RateEstimate } from "../lib/sim/tnoSpline";
import Panel from "./Panel";

/**
 * /physics: TNO-Quantum's tno-qkd-key-rate v2.0.5 asymptotic decoy-state BB84 rate (its linear-programming bounds),
 * computed in the browser from a copy of the model (lib/sim/tnoSpline.ts), beside the page's closed-form Lo-Ma rate.
 * A copy exists for each pair of decoys lib/sim/tnoModel.ts lists, each made and judged once (tools/tno-spline); the
 * panel uses the one made for the decoys above. Its files are fetched only when asked for, from this site, and checked
 * by SHA-256 first. It answers only inside the box the copy was made for; outside, it says which input and computes
 * nothing. The reader can run the copy's judged test set again in this browser (lib/sim/tnoRecheck.ts, in a worker).
 */

export interface PageInputs {
  detectorEfficiency: number;
  fiberAttenuationDbPerKm: number;
  linkLengthKm: number;
  darkCountRateHz: number;
  misalignmentErrorEd: number;
  mu: number;
  nu1: number;
  nu2: number;
}

/** The page's parameters as TNO's inputs: attenuation is the fibre's loss over the link. */
export function tnoInput(p: PageInputs): RawInput {
  return {
    attenuationDb: p.fiberAttenuationDbPerKm * p.linkLengthKm, efficiency: p.detectorEfficiency,
    darkCountsPerSecond: p.darkCountRateHz, misalignment: p.misalignmentErrorEd, mu: p.mu,
  };
}

const decoyText = (c: TnoCopy) => `ν₁ = ${c.decoys[0]}, ν₂ = ${c.decoys[1]}`;

/** Why no copy answers for these inputs, or null when `copy` does. */
export function whyNot(p: PageInputs, copy: TnoCopy | null = copyFor(p.nu1, p.nu2)): string | null {
  if (!copy) {
    return `the copies were made for the decoys ${COPIES.map(decoyText).join(", and ")}, and the parameters above have ν₁ = ${p.nu1} and ν₂ = ${p.nu2}; set them to one of those to compare`;
  }
  const x = tnoInput(p);
  const [dcLo, dcHi] = copy.darkCountsPerSecond;
  if (inRange(x) && x.darkCountsPerSecond >= dcLo && x.darkCountsPerSecond <= dcHi) return null;
  const out: string[] = [];
  const check = (name: string, v: number, [lo, hi]: readonly [number, number]) => {
    if (!(v >= lo && v <= hi)) out.push(`${name} ${v} is outside ${lo} to ${hi}`);
  };
  check("the link's attenuation (dB)", x.attenuationDb, RANGES.attenuationDb);
  check("detector efficiency", x.efficiency, RANGES.efficiency);
  check("dark counts per second", x.darkCountsPerSecond, [Math.max(dcLo, RANGES.darkCountsPerSecond[0]), Math.min(dcHi, RANGES.darkCountsPerSecond[1])]);
  if (copy.darkCountsNote && x.darkCountsPerSecond < dcLo) out.push(copy.darkCountsNote);
  check("misalignment e_d", x.misalignment, RANGES.misalignment);
  check("μ", x.mu, RANGES.mu);
  return `outside the box this copy was made for: ${out.join("; ")}`;
}

const CELL: React.CSSProperties = { background: "#070b14", border: "1px solid #1d2741", borderRadius: 6, padding: "8px 10px" };

function Cell({ label, value }: { label: string; value: string }) {
  return (
    <div style={CELL}>
      <div style={{ fontSize: 10, color: "#6b7796" }}>{label}</div>
      <div style={{ fontSize: 15, color: "#d8e1ff", fontFamily: "monospace" }}>{value}</div>
    </div>
  );
}

export function describeEstimate(e: RateEstimate, closedForm: number | undefined): { rate: string; ratio: string } {
  if (e.noKey || e.rate === null) return { rate: "no key", ratio: "—" };
  const ratio = closedForm !== undefined && closedForm > 0 ? (e.rate / closedForm).toPrecision(3) : "—";
  return { rate: e.rate.toExponential(3), ratio };
}

const pct = (x: number, digits: number) => `${(x * 100).toFixed(digits)} %`;
const us = (s: number) => `${(s * 1e6).toFixed(2)} µs`;

/** The judged figures beside this browser's, for one copy (exported for its test). */
export function RecheckTable({ copy, result }: { copy: TnoCopy; result: Recheck }) {
  const j = copy.judged;
  const rows: [string, string, string][] = [
    ["Points with TNO's rate ≥ 1e-6", `${j.keyedAbove1e6} of ${j.points}`, `${result.keyedAbove1e6} of ${result.points}`],
    ["Relative error, 95th percentile", pct(j.p95, 4), pct(result.p95, 4)],
    ["Relative error, median", pct(j.median, 5), pct(result.median, 5)],
    ["No-key call right", pct(j.noKeyAccuracy, 2), pct(result.noKeyAccuracy, 2)],
    ["Rate ≥ 1e-6 called no key", `${j.missed}`, `${result.missed}`],
    ["Time a point", `${us(j.chromeSecondsPerPoint)} (headless Chrome)`, us(result.secondsPerPoint)],
  ];
  const cell: React.CSSProperties = { padding: "3px 8px", borderBottom: "1px solid #1d2741", fontSize: 12 };
  return (
    <table style={{ borderCollapse: "collapse", marginTop: 8, width: "100%" }}>
      <thead><tr><th style={{ ...cell, textAlign: "left" }} /><th style={{ ...cell, textAlign: "left" }}>Judged</th><th style={{ ...cell, textAlign: "left" }}>This browser</th></tr></thead>
      <tbody>{rows.map(([a, b, c]) => <tr key={a}><td style={cell}>{a}</td><td style={cell}>{b}</td><td style={cell}>{c}</td></tr>)}</tbody>
      <tfoot><tr><td style={cell} colSpan={3}>
        Largest relative difference from SciPy&apos;s values for the same files: rate {result.fromScipy.rate.toExponential(1)}
        {Number.isNaN(result.fromScipy.pNoKey) ? "" : `, no-key probability ${result.fromScipy.pNoKey.toExponential(1)}`}
        {result.outside ? `; ${result.outside} points outside the box` : ""}.
      </td></tr></tfoot>
    </table>
  );
}

export default function TnoCopyPanel({ inputs, closedForm, preloaded }: {
  /** Null when the page lacks a parameter (its own panel then says which). */
  inputs: PageInputs | null;
  /** The page's closed-form SKR per pulse, for the ratio. */
  closedForm: number | undefined;
  /** Models to show at once (the tests); the page leaves it out and the reader loads them. */
  preloaded?: LoadedModel[];
}) {
  const narrow = useNarrowLayout();
  const [models, setModels] = useState<Record<string, LoadedModel>>(() => Object.fromEntries((preloaded ?? []).map((m) => [m.copy.id, m])));
  const [state, setState] = useState<"idle" | "loading" | "checking" | "error">("idle");
  const [error, setError] = useState("");
  const [rechecks, setRechecks] = useState<Record<string, Recheck>>({});
  const copy = inputs ? copyFor(inputs.nu1, inputs.nu2) : null;
  const loaded = copy ? models[copy.id] : undefined;

  const load = async (c: TnoCopy) => {
    setState("loading");
    try {
      const m = await loadTnoModel(c);
      setModels((prev) => ({ ...prev, [c.id]: m }));
      setState("idle");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setState("error");
    }
  };
  const recheck = async (m: LoadedModel) => {
    setState("checking");
    try {
      const test = await fetchChecked(m.copy.files.test);
      const worker = new Worker(new URL("../lib/sim/tnoRecheck.worker.ts", import.meta.url), { type: "module" });
      const reply = await new Promise<RecheckReply>((resolve) => {
        worker.onmessage = (e: MessageEvent<RecheckReply>) => resolve(e.data);
        worker.onerror = (e) => resolve({ ok: false, error: e.message || "the worker failed" });
        const request: RecheckRequest = { header: m.header, coef: m.model.coef.buffer.slice(0) as ArrayBuffer, test };
        worker.postMessage(request, [request.coef, request.test]);
      });
      worker.terminate();
      if (!reply.ok) throw new Error(reply.error);
      setRechecks((prev) => ({ ...prev, [m.copy.id]: reply.result }));
      setState("idle");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setState("error");
    }
  };

  const why = inputs ? whyNot(inputs, copy) : "a parameter above is missing";
  const est = loaded && inputs && why === null ? estimate(loaded.model, tnoInput(inputs)) : null;
  const shown = est ? describeEstimate(est, closedForm) : null;
  const target = copy ?? COPIES[0];
  const mb = ((target.files.header.bytes + target.files.coef.bytes) / 1e6).toFixed(1);
  const j = target.judged;
  const busy = state === "loading" || state === "checking";
  const button = (label: string, onClick: () => void) => (
    <button onClick={onClick} disabled={busy}
            style={{ background: "#5b8def", color: "#fff", border: "none", borderRadius: 4, padding: "6px 14px",
                     fontSize: 13, cursor: busy ? "not-allowed" : "pointer", fontWeight: 600, opacity: busy ? 0.5 : 1 }}>
      {label}
    </button>
  );
  return (
    <Panel title="Key-rate (client-side · TNO v2.0.5's decoy-state bounds, a spline copy)" style={{ marginTop: 16 }}>
      <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
        {copy && !loaded && button(state === "loading" ? "Loading…" : `Load TNO's model for ${decoyText(copy)} (${mb} MB, checked by SHA-256)`, () => load(copy))}
        {loaded && button(state === "checking" ? "Re-checking…" : `Re-run its judged test in this browser (${(loaded.copy.files.test.bytes / 1e6).toFixed(2)} MB more)`, () => recheck(loaded))}
        {state === "error" && <span role="status" style={{ fontSize: 12, color: "#e0777d" }}>Not done: {error}</span>}
      </div>
      {loaded && (
        <>
          <div style={{ display: "grid", gap: 12, marginTop: 8,
                        gridTemplateColumns: narrow ? `repeat(2, ${NARROW_COLUMN})` : "repeat(3, 1fr)" }}>
            <Cell label="SKR (bits/pulse) · TNO copy" value={shown ? shown.rate : "—"} />
            <Cell label="TNO copy ÷ closed form" value={shown ? shown.ratio : "—"} />
            <Cell label="Q_μ (TNO's gain)" value={est ? est.gain.toExponential(3) : "—"} />
          </div>
          <p style={{ fontSize: 11, color: colors.textMute, marginBottom: 0 }}>
            Loaded in {loaded.seconds.toFixed(2)} s ({(loaded.bytes / 1e6).toFixed(2)} MB from this site, both files
            matching their SHA-256), and computed in the browser.
          </p>
          {rechecks[loaded.copy.id] && <RecheckTable copy={loaded.copy} result={rechecks[loaded.copy.id]} />}
        </>
      )}
      {why !== null && (
        <p role="status" style={{ fontSize: 12, color: "#e0777d", margin: "8px 0 0" }}>Not computed: {why}.</p>
      )}
      <p style={{ fontSize: 11, color: colors.textMute, marginBottom: 0 }}>
        A copy of TNO-Quantum&apos;s tno-qkd-key-rate v2.0.5 (Apache-2.0): its asymptotic decoy-state BB84 rate,
        whose single-photon terms are linear-programming bounds, at the signal intensity μ with the decoys above ({decoyText(target)}).
        The copy is a cubic spline of that rate over the transmittance, the dark-count probability, e_d and μ, made from
        {" "}{j.gridNodes.toLocaleString("en-US")} of TNO&apos;s values, and a small network that says where there is no key. On a held-out
        test set, looked at once with its criteria set beforehand, its rate was within {pct(j.p95, 3)} of TNO&apos;s for 95 % of
        the points with a rate of 1e-6 or more, its no-key call was right for {pct(j.noKeyAccuracy, 2)} of the points and called
        {" "}{j.missed === 0 ? "none" : j.missed} of those no key, and it took {(j.chromeSecondsPerPoint * 1e6).toFixed(0)} µs a point in Chrome.
        TNO counts dark counts per detection window at 10⁷ windows a second, as the testbed configures it, so its
        dark-count probability is the rate over 10⁷, not over the pulse rate as the closed form above takes it; the two
        models also differ in sifting and error correction, so their ratio is not 1 (the /verify page compares them). A
        model of TNO&apos;s model: no finite-key effects, the intensities not optimised, and not a measured rate.
        It copies v2.0.5&apos;s output as it is: at low gains v2.0.5&apos;s own linear programs are solved only to
        tolerances near the gains, which can move its rate (TNO-Quantum/communication.qkd_key_rate#10).
      </p>
    </Panel>
  );
}
