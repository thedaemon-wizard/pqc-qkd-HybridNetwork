import { useState } from "react";

import { colors } from "../lib/commonStyles";
import { NARROW_COLUMN, useNarrowLayout } from "../lib/layout";
import { loadTnoModel, MODEL_FILES, type LoadedModel } from "../lib/sim/tnoModel";
import { DECOYS, estimate, inRange, RANGES, type RawInput, type RateEstimate } from "../lib/sim/tnoSpline";
import Panel from "./Panel";

/**
 * /physics: TNO-Quantum's tno-qkd-key-rate v2.0.5 asymptotic decoy-state BB84 rate (its linear-programming bounds),
 * computed in the browser from a copy of the model (lib/sim/tnoSpline.ts), beside the page's closed-form Lo-Ma rate.
 * The copy's files (2.5 MB) are fetched only when asked for, from this site, and checked by SHA-256 first. It answers
 * only for decoys 0.1 and 0.01 and inputs inside the box it was made for; outside, it says which input and computes
 * nothing.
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

/** Why the copy does not answer for these inputs, or null when it does. */
export function whyNot(p: PageInputs): string | null {
  const same = (a: number, b: number) => Math.abs(a - b) <= 1e-12;
  if (!same(p.nu1, DECOYS[0]) || !same(p.nu2, DECOYS[1])) {
    return `the copy was made with the decoys at ν₁ = ${DECOYS[0]} and ν₂ = ${DECOYS[1]} and the parameters above have ν₁ = ${p.nu1} and ν₂ = ${p.nu2}; set them to ${DECOYS[0]} and ${DECOYS[1]} above to compare`;
  }
  const x = tnoInput(p);
  if (inRange(x)) return null;
  const out: string[] = [];
  const check = (name: string, v: number, [lo, hi]: readonly [number, number]) => {
    if (!(v >= lo && v <= hi)) out.push(`${name} ${v} is outside ${lo} to ${hi}`);
  };
  check("the link's attenuation (dB)", x.attenuationDb, RANGES.attenuationDb);
  check("detector efficiency", x.efficiency, RANGES.efficiency);
  check("dark counts per second", x.darkCountsPerSecond, RANGES.darkCountsPerSecond);
  check("misalignment e_d", x.misalignment, RANGES.misalignment);
  check("μ", x.mu, RANGES.mu);
  return `outside the box the copy was made for: ${out.join("; ")}`;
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

export default function TnoCopyPanel({ inputs, closedForm, preloaded }: {
  /** Null when the page lacks a parameter (its own panel then says which). */
  inputs: PageInputs | null;
  /** The page's closed-form SKR per pulse, for the ratio. */
  closedForm: number | undefined;
  /** A model to show at once (the tests); the page leaves it out and the reader loads it. */
  preloaded?: LoadedModel;
}) {
  const narrow = useNarrowLayout();
  const [loaded, setLoaded] = useState<LoadedModel | null>(preloaded ?? null);
  const [state, setState] = useState<"idle" | "loading" | "error">("idle");
  const [error, setError] = useState("");
  const load = async () => {
    setState("loading");
    try {
      setLoaded(await loadTnoModel());
      setState("idle");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setState("error");
    }
  };
  const why = inputs ? whyNot(inputs) : "a parameter above is missing";
  const est = loaded && inputs && why === null ? estimate(loaded.model, tnoInput(inputs)) : null;
  const shown = est ? describeEstimate(est, closedForm) : null;
  const mb = ((MODEL_FILES.header.bytes + MODEL_FILES.coef.bytes) / 1e6).toFixed(1);
  return (
    <Panel title="Key-rate (client-side · TNO v2.0.5's decoy-state bounds, a spline copy)" style={{ marginTop: 16 }}>
      {!loaded && (
        <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <button onClick={load} disabled={state === "loading"}
                  style={{ background: "#5b8def", color: "#fff", border: "none", borderRadius: 4, padding: "6px 14px",
                           fontSize: 13, cursor: state === "loading" ? "not-allowed" : "pointer", fontWeight: 600,
                           opacity: state === "loading" ? 0.5 : 1 }}>
            {state === "loading" ? "Loading…" : `Load TNO's model (${mb} MB, checked by SHA-256)`}
          </button>
          {state === "error" && <span role="status" style={{ fontSize: 12, color: "#e0777d" }}>Not loaded: {error}</span>}
        </div>
      )}
      {loaded && (
        <>
          <div style={{ display: "grid", gap: 12,
                        gridTemplateColumns: narrow ? `repeat(2, ${NARROW_COLUMN})` : "repeat(3, 1fr)" }}>
            <Cell label="SKR (bits/pulse) · TNO copy" value={shown ? shown.rate : "—"} />
            <Cell label="TNO copy ÷ closed form" value={shown ? shown.ratio : "—"} />
            <Cell label="Q_μ (TNO's gain)" value={est ? est.gain.toExponential(3) : "—"} />
          </div>
          {why !== null && (
            <p role="status" style={{ fontSize: 12, color: "#e0777d", margin: "8px 0 0" }}>Not computed: {why}.</p>
          )}
          <p style={{ fontSize: 11, color: colors.textMute, marginBottom: 0 }}>
            Loaded in {loaded.seconds.toFixed(2)} s ({(loaded.bytes / 1e6).toFixed(2)} MB from this site, both files
            matching their SHA-256), and computed in the browser.
          </p>
        </>
      )}
      <p style={{ fontSize: 11, color: colors.textMute, marginBottom: 0 }}>
        A copy of TNO-Quantum&apos;s tno-qkd-key-rate v2.0.5 (Apache-2.0): its asymptotic decoy-state BB84 rate,
        whose single-photon terms are linear-programming bounds, at the signal intensity μ with decoys 0.1 and 0.01.
        The copy is a cubic spline of that rate over the transmittance, the dark-count probability, e_d and μ, made from
        307,461 of TNO&apos;s values, and a small network that says where there is no key. On a held-out test set,
        looked at once with its criteria set beforehand, its rate was within 0.084 % of TNO&apos;s for 95 % of the
        points with a rate of 1e-6 or more, its no-key call was right for 99.68 % of the points and called none of
        those no key, and it took 8 µs a point in Chrome. TNO counts dark counts per detection window at 10⁷ windows a
        second, as the testbed configures it, so its dark-count probability is the rate over 10⁷, not over the pulse
        rate as the closed form above takes it; the two models also differ in sifting and error correction, so their
        ratio is not 1 (the /verify page compares them). A model of TNO&apos;s model: no finite-key effects, the
        intensities not optimised, and not a measured rate.
      </p>
    </Panel>
  );
}
