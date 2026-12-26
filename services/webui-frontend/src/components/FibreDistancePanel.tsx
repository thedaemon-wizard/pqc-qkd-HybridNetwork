import { useState } from "react";

import { colors } from "../lib/commonStyles";
import { FILTER_GHZ, longestFibreKm, POWERS_MW, type QuantumNm } from "../lib/sim/fibreDistance";
import Panel from "./Panel";

/** /physics: how far a key reaches when data light shares the fibre (lib/sim/fibreDistance.ts). */

const WAVELENGTHS: readonly QuantumNm[] = [1548, 1310];
const dbmOf = (mw: number) => 10 * Math.log10(mw);
const arxiv = (id: string) => <a href={`https://arxiv.org/abs/${id}`} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>arXiv:{id}</a>;

const field: React.CSSProperties = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column", gap: 4, minWidth: 0 };
const cell: React.CSSProperties = { padding: "3px 8px", borderBottom: `1px solid ${colors.border}`, textAlign: "right" };
const note: React.CSSProperties = { fontSize: 12, color: colors.textSec, lineHeight: 1.5, margin: "8px 0 0" };

export default function FibreDistancePanel() {
  const [nm, setNm] = useState<QuantumNm>(1548);
  const [dbm, setDbm] = useState(0);
  const [ghz, setGhz] = useState(100);
  const mw = `${Number((10 ** (dbm / 10)).toPrecision(2))} mW`;
  // Whole kilometres, rounded down, as the paper's tables give them.
  const reach = (at: QuantumNm, power: number) => Math.floor(longestFibreKm(at, power, ghz));

  return (
    <Panel title="Data light in the same fibre: how far a key still reaches (a model)" style={{ marginTop: 16 }}>
      <p style={{ ...note, margin: "0 0 10px" }}>
        The quantum signal shares one fibre with 1550 nm data light, sent both ways. The data light puts stray photons
        into the quantum receiver, and past some length no key is left. This is not the decoy-state key rate above:
        it is a model of its own, and the parameters above do not enter it.
      </p>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 12 }}>
        <label style={field}>
          Quantum wavelength
          <select value={nm} onChange={(e) => setNm(Number(e.target.value) as QuantumNm)}>
            {WAVELENGTHS.map((w) => <option key={w} value={w}>{w} nm</option>)}
          </select>
        </label>
        <label style={field}>
          Data light, each way: {mw} ({dbm} dBm)
          <input type="range" min={dbmOf(POWERS_MW[0])} max={dbmOf(POWERS_MW[POWERS_MW.length - 1])} step={1} value={dbm}
                 aria-valuetext={mw} onChange={(e) => setDbm(Number(e.target.value))} />
        </label>
        <label style={field}>
          Filter width: {ghz} GHz
          <input type="range" min={FILTER_GHZ.min} max={FILTER_GHZ.max} step={10} value={ghz}
                 aria-valuetext={`${ghz} GHz`} onChange={(e) => setGhz(Number(e.target.value))} />
        </label>
      </div>
      <p role="status" style={{ fontSize: 15, color: colors.textPri, margin: "12px 0" }}>
        Longest fibre with a key at {nm} nm: <b>{reach(nm, 10 ** (dbm / 10))} km</b>
      </p>
      <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec }}>
        <caption style={{ textAlign: "left", paddingBottom: 4 }}>The same at this filter width, in km</caption>
        <thead>
          <tr>
            <th scope="col" style={{ ...cell, textAlign: "left" }}>Data light, each way</th>
            {WAVELENGTHS.map((w) => <th key={w} scope="col" style={cell}>{w} nm</th>)}
          </tr>
        </thead>
        <tbody>
          {POWERS_MW.map((p) => (
            <tr key={p}>
              <th scope="row" style={{ ...cell, textAlign: "left", fontWeight: 400 }}>{p} mW</th>
              {WAVELENGTHS.map((w) => <td key={w} style={{ ...cell, color: w === nm ? colors.textPri : undefined }}>{reach(w, p)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
      <p style={note}>
        <b>The model.</b> Asymptotic BB84 of {arxiv("2612.29498v1")} (17 December 2026, a preprint) at its settings:
        fibre loss 0.2 dB/km at 1548 nm and 0.35 at 1310 nm, detectors of 10% efficiency with 50,000 dark counts a
        second each, and 90 dB of isolation. The filter width is its σ_f/2π, the offset at which the filter passes 1/e of the
        light; the full width at half maximum is 1.67 times that. This page takes the filter&apos;s effective width as the
        integral in the paper&apos;s Eq. (22); Eq. (26) as printed, without the factor √π that we find in that integral,
        gives longer distances at 1548 nm, by 7.5 to 14.7 km at the settings of the paper&apos;s table.
      </p>
      <p style={note}>
        <b>What it leaves out.</b> The source sends single photons, every photon arrives on time (no jitter, no
        dispersion), and the detectors are taken to tell one photon from several. The photon&apos;s width and the
        detection window are the best ones for each distance, and that window, 1 ps, is far shorter than common
        detectors resolve. Raman noise at 1310 nm is taken as zero: scaled from the noise measured in {arxiv("2612.12793v1")},
        whose detectors are of 10% efficiency too, it would take up to 0.4 km off for filters to 100 GHz, and up to
        3.6 km at 1200 GHz and 10 mW.
      </p>
      <p style={note}>
        <b>A measured link.</b> That second paper ran another protocol, BBM92 with entangled photons at 1310 nm, for nine
        days over 29.5 km of installed fibre (11.5 dB), with 1550 nm data light of 0.19 mW along the quantum signal and
        1.13 mW against it, behind a 100 GHz filter: 60 bit/s and 6.7% QBER on average. That is the length of the link, not
        the longest possible.
      </p>
    </Panel>
  );
}
