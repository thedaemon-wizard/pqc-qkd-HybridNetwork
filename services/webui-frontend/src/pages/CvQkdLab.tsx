import { useMemo, useRef, useState, type ChangeEvent, useEffect } from "react";
import { Link, useSearchParams } from "react-router";
import Plot from "react-plotly.js";
import Button from "../components/Button";
import CvQkdReconciliationTable from "../components/CvQkdReconciliationTable";
import CvExperimentPanel from "../components/CvExperimentPanel";
import CvFlowPanel from "../components/CvFlowPanel";
import CvHybridChannel from "../components/CvHybridChannel";
import CvQkdReportedData from "../components/CvQkdReportedData";
import CvQkdRunPanel, { DEFAULT_RUN_SPEED_MS, RUN_SPEEDS } from "../components/CvQkdRunPanel";
import KeyLabSection from "../components/KeyLabSection";
import KeyDeliverySection from "../components/KeyDeliverySection";
import ClassicalKeyAssignment from "../components/ClassicalKeyAssignment";
import CvQkdTwoLinkPanel from "../components/CvQkdTwoLinkPanel";
import CvQkdTwoWayPanel from "../components/CvQkdTwoWayPanel";
import { CVQKD_TWO_LINK_SVG_ID } from "../components/CvQkdTwoLinkSvg";
import { CVQKD_TWO_WAY_SVG_ID } from "../components/CvQkdTwoWaySvg";
import { EMPTY_KEYLAB, addBlockKeys, liveKeys } from "../lib/sim/keyLab";
import { getKeyLabState, subscribeKeyLab, updateKeyLab } from "../lib/sim/keyLabStore";
import { CVQKD_RUN_SVG_ID } from "../components/CvQkdRunSvg";
import E2eStepLink from "../components/E2eStepLink";
import ExportToolbar from "../components/ExportToolbar";
import KPI from "../components/KPI";
import PageHeader from "../components/PageHeader";
import { reachText } from "../lib/sim/protocolRates";
import Panel from "../components/Panel";
import FibreLayerPanel from "../components/FibreLayerPanel";
import { FIBRE_LAYER_SVG_ID } from "../components/FibreLayerSvg";
import QkdnLayersFigure from "../components/QkdnLayersFigure";
import { atPower, oneWayRow, roundTripRow } from "../lib/sim/fibreRows";
import { layersForTabA, layersForTabB, layersForTabC } from "../lib/sim/layersContent";
import { NETWORK_DEFAULTS, type NetworkSettings } from "../lib/sim/classicalKeyAssignment";
import RamanDirections from "../components/RamanDirections";
import ScrollRegion from "../components/ScrollRegion";
import { useCvRun } from "../components/useCvRun";
import { useStageRun } from "../components/useStageRun";
import { cell, colors } from "../lib/commonStyles";
import { tabAfterKey } from "../lib/disclosure";
import { figureMotion, pageRunStatus, runStatusLine, type FigureMotion, type RunAction } from "../lib/runMotion";
import { narrowColumns, useNarrowLayout, usePrefersReducedMotion } from "../lib/layout";
import { PLOT_CONFIG } from "../lib/plotConfig";
import { fmtNoise, fmtRate, ramanStates, ramanSteps } from "../lib/replay/ramanSteps";
import { RUN_DEFAULTS, blockSplit, checkSeed, expectedFiniteRate, linkAt, type RunLink, type RunSettings } from "../lib/sim/cvqkdRun";
import { TWO_WAY_DEFAULTS, TWO_WAY_REPORTED, twoWaySummary, type TwoWayParams } from "../lib/sim/cvqkdTwoWay";
import { runLogLines } from "../lib/sim/cvqkdRunView";
import { tabCLogLines } from "../lib/sim/cvqkdRunLog";
import { stageAt, twoWayStages } from "../lib/sim/cvqkdTwoWayStages";
import {
  CURVE_MAX_KM, PAGE_DEFAULTS, PAGE_LENGTH_KM, POWER_MAX_DBM, POWER_MIN_DBM, QI2010_FIG4, curveLengths, curvePowers,
  fibreTransmittance, maxDistanceKm, maxPowerDbm, nullKeyExcessNoise, plobBound, ramanTerms, rateAt,
  type CvParams, type Detection, type PowerReference,
} from "../lib/sim/cvqkdWdm";
import { seedFromLocation } from "../lib/sim/runSeed";

/**
 * CV-QKD Lab: a run of GG02 from symbols to key, block by block, and on a tab of its own the
 * key rate next to classical channels in the same fibre, against length and against the
 * classical channels' power. Each tab with a run draws its link by ITU-T Y.3800's layers and
 * the fibre under them, with a what-if power of its own that is not a time sequence.
 *
 * Everything here is computed in the browser, and the page makes no request of its own
 * (exports excepted, as on every page). The banner says what it is before anything is
 * shown. docs/keyrate.md section 10 derives the model: tools/cvqkd_wdm.py, the reference
 * for the curves, holds them to three papers' published numbers, and tools/cvqkd_run.py,
 * the reference for the run, holds its estimators and its finite-size rate to their
 * closed forms. The run's clock is its runner's (lib/sim/cvqkdRunner.ts), its blocks are
 * computed in a Web Worker, tab C's stages are counted by their own runner
 * (lib/sim/stageRunner.ts), and this file starts no timer of its own.
 *
 * One status for the page (lib/runMotion.ts): running while any of the three runs runs,
 * paused once one has gone a step, stopped before the first and after Reset. Every tab's
 * status line and every figure read it, so a figure moves only while the run runs, and
 * for that step's motion after a Step.
 */

/** A number input: its key, label, limits and step. A value outside the limits, or none, is not taken. */
interface Field {
  key: keyof CvParams;
  label: string;
  min: number;
  max: number;
  step: number;
  /** The input shows the value over this (the Raman coefficient is shown in units of 1e-9). */
  scale?: number;
  integer?: boolean;
}

const RECEIVER_FIELDS: Field[] = [
  { key: "vA", label: "Modulation variance V_A (SNU)", min: 0.1, max: 100, step: 0.1 },
  { key: "eta", label: "Receiver efficiency, trusted", min: 0.01, max: 1, step: 0.001 },
  { key: "vEl", label: "Electronic noise, trusted (SNU)", min: 0, max: 1, step: 0.001 },
  { key: "xi0", label: "The system's own excess noise, at the input (SNU)", min: 0, max: 1, step: 0.001 },
  { key: "beta", label: "Reconciliation efficiency", min: 0.5, max: 1, step: 0.001 },
];
const FIBRE_FIELDS: Field[] = [
  { key: "alphaDbPerKm", label: "Fibre loss (dB/km)", min: 0.1, max: 1, step: 0.001 },
  { key: "lambdaNm", label: "Quantum channel wavelength (nm)", min: 1260, max: 1675, step: 0.01 },
  { key: "ramanCoefficient", label: "Raman coefficient (1e-9 per km per nm)", min: 0, max: 20, step: 0.01, scale: 1e-9 },
  { key: "forwardChannels", label: "Classical channels with the signal", min: 0, max: 200, step: 1, integer: true },
  { key: "backwardChannels", label: "Classical channels against it", min: 0, max: 200, step: 1, integer: true },
  { key: "powerDbm", label: "Power per classical channel (dBm)", min: -40, max: 25, step: 0.1 },
];
const LENGTH_LABEL = "Fibre length for the run, the power curve and the fibre (km)";
const LENGTH_MAX_KM = 200;

const DETECTION_NAMES: Record<Detection, string> = {
  homodyne: "Homodyne: one quadrature per symbol",
  heterodyne: "Heterodyne: both quadratures",
};
const REFERENCE_NAMES: Record<PowerReference, string> = {
  launch: "At its launch into the fibre",
  received: "At the far end of the fibre, as Qi et al. set it",
};

/** Qi et al. (2010), Fig. 4, read from the figure (tools/cvqkd_wdm.py, qi2010_fig4). */
const QI_FIG4_READ = { 0: 50.65, 1: 31.84, 38: 9.91 } as const;
const QI_FIG4_RATES_READ = [[10, 0.1747], [20, 0.05817], [30, 0.01937]] as const;
const QI_ARXIV = "https://arxiv.org/abs/1006.0726";

/** Each result with its conditions. Selected, and not a ranking: protocols, receivers, fibres and key lengths differ. */
const REPORTED: { who: string; what: string; result: string; ref: string; url: string }[] = [
  {
    who: "Kumar, Qin and Alléaume",
    what: "GG02, homodyne, 1 MHz; one classical channel at 1550.12 nm and the quantum channel at 1531.12 nm, in a lab",
    result: "25 km: 24.11 kbit/s beside a 0 dBm channel running with the signal, 22.98 kbit/s with it running against; "
      + "0.49 kbit/s at 75 km with that channel at -3 dBm (with) or -9 dBm (against). Finite size, collective attacks",
    ref: "New J. Phys. 17, 043027 (2015), Sec. VI", url: "https://arxiv.org/abs/1412.1403",
  },
  {
    who: "Qi, Zhu, Qian and Lo",
    what: "A simulation, not an experiment: GG02 with homodyne detection and the parameters this page starts from",
    result: "38 channels at 0 dBm each, set at the fibre's far end, leave about 10 km of fibre with key (Fig. 4)",
    ref: "New J. Phys. 12, 103042 (2010)", url: QI_ARXIV,
  },
  {
    who: "Hajomer, Derkach, Usenko, Andersen and Gehring",
    what: "Gaussian modulation, heterodyne, a local oscillator at the receiver, 125 MBaud; 17 CWDM channels of about 1 mW each",
    result: "120 km of ultralow-loss fibre (20.17 dB): 48.3 kbit/s, asymptotic; a finite-size key at 100 km. The authors "
      + "saw no effect of the classical channels on the excess noise",
    ref: "Phys. Rev. Lett. 135, 170804 (2025)", url: "https://arxiv.org/abs/2502.17388",
  },
  {
    who: "Kawakami, Kawahara, Okamura and Maeda (NEC)",
    what: "Discrete modulation (QPSK) at 800 MBaud with a numerical security proof, which this page does not compute; "
      + "124 channels of 75 GHz in the C and L bands, +19 dBm in all, 20 km of G.654.E fibre",
    result: "107 kbit/s with the quantum channel in the C band and 986 kbit/s in the S band (1480 nm), where the measured "
      + "in-band noise, mostly Raman, was about 5 dB lower",
    ref: "Entropy 27(1), 45 (2025)", url: "https://doi.org/10.3390/e27010045",
  },
  {
    who: "Eriksson et al.",
    what: "Four-state discrete modulation at 10 MHz over 10 km; 100 channels of 24.5 GBaud PM-16QAM (18.3 Tbit/s), 12.9 dBm in all",
    result: "27.2 kbit/s without the channels and 28.9 kbit/s with them, 24-hour means, once the amplifiers' in-band "
      + "noise was filtered out",
    ref: "Commun. Phys. 2, 9 (2019)", url: "https://doi.org/10.1038/s42005-018-0105-5",
  },
  {
    who: "NEC, NICT and Toshiba",
    what: "A C+L-band ROADM system at NICT, 25 km: NEC's CV-QKD and Toshiba's BB84 beside +17 dBm of dummy channels "
      + "(47.2 Tbit/s equivalent) and real 400G and 800G channels",
    result: "Keys from both systems at once for 8 hours, the data channels free of errors. The release gives no key rate",
    ref: "NEC press release, 2025-07-28 (Japanese)", url: "https://jpn.nec.com/press/202507/20250728_02.html",
  },
];

const ETSI_012 = "https://www.etsi.org/deliver/etsi_gs/QKD/001_099/012/01.01.01_60/gs_qkd012v010101p.pdf";
const ETSI_003 = "https://www.etsi.org/deliver/etsi_gr/QKD/001_099/003/02.01.01_60/gr_qkd003v020101p.pdf";

/** Which of tab A's two figures the toolbar's PNG and recordings save; its CSV is the run's either way. */
type Saved = "run" | "coexistence";

/** A one-way row's readout, with a word when the run above leaves the classical channels out. */
function withRunNote<T extends { readout: string }>(r: T, withClassical: boolean): T {
  return withClassical ? r : { ...r, readout: `${r.readout} The run above leaves the classical channels out.` };
}
type TabId = "a" | "b" | "c" | "d";
const SAVED_LABEL = "What PNG, the recordings and CSV save";
const SAVED_NAMES: Record<Saved, string> = {
  run: "The run: its figure, and a row per block",
  coexistence: "The fibre under the run: its figure, and a row per block",
};

const sameReceiver = (a: CvParams, b: CvParams) =>
  a.detection === b.detection && a.vA === b.vA && a.eta === b.eta && a.vEl === b.vEl && a.xi0 === b.xi0
  && a.beta === b.beta && a.alphaDbPerKm === b.alphaDbPerKm;

/** Tab D's choice of fibre for the classical-channel model, its note of which model that is, and tab C's of its own. */
export const COEX_FIBRE_LABEL = "The classical-channel curves and the table below use";
export const COEX_ONE_WAY_NOTE = "The curves and the table below are the single-direction GG02 model of tab A's run, not tab C's two-way protocol.";
export const COEX_TWO_WAY_NOTE = "Tab C's fibre above takes these channels with this page's assumption, not its paper's, which gives no model of Raman noise from classical channels.";

export default function CvQkdLab() {
  const narrow = useNarrowLayout();
  const reduced = usePrefersReducedMotion();
  const [params, setParams] = useState<CvParams>({ ...PAGE_DEFAULTS });
  const [lengthKm, setLengthKm] = useState<number>(PAGE_LENGTH_KM);
  const [lengthBA, setLengthBA] = useState<number>(PAGE_LENGTH_KM);
  // Which of tab B's fibres tab D's model uses (fibre 1 is tab A's run's fibre).
  const [coexFibre, setCoexFibre] = useState<"ab" | "ba">("ab");
  const [twoWayParams, setTwoWayParams] = useState<TwoWayParams>({ ...TWO_WAY_DEFAULTS });
  // What the reader pressed last on the run bar, and each run's count when it was pressed: a figure starts to move once
  // its own run has gone a step since, so it never replays the step it already showed.
  const [action, setAction] = useState<RunAction>("reset");
  const [pressedAt, setPressedAt] = useState({ a: 0, ba: 0, c: 0 });
  const [settings, setSettings] = useState<RunSettings>({ ...RUN_DEFAULTS });
  const [withClassical, setWithClassical] = useState(true);
  const [speedMs, setSpeedMs] = useState<number>(DEFAULT_RUN_SPEED_MS);
  const [saved, setSaved] = useState<Saved>("run");
  // The physical layer's what-if power (dBm), its own control; null for the power set below. Not a time sequence.
  const [whatIf, setWhatIf] = useState<number | null>(null);
  // The classical network's settings, which the layered figure's key flow and the key assignment both read.
  const [network, setNetwork] = useState<NetworkSettings>({ ...NETWORK_DEFAULTS });
  const [searchParams, setSearchParams] = useSearchParams();
  const tabParam = searchParams.get("tab");
  const tab: TabId = tabParam === "b" || tabParam === "c" || tabParam === "d" ? tabParam : "a";
  const coexLengthKm = coexFibre === "ba" ? lengthBA : lengthKm;
  function setTab(next: TabId) {
    if (next === tab) return;
    const q = new URLSearchParams(searchParams);
    if (next === "a") q.delete("tab"); else q.set("tab", next);
    setSearchParams(q);
    document.getElementById(`cvqkd-tab-${next}`)?.focus();
  }
  function tabKey(e: { key: string; preventDefault: () => void }, t: TabId) {
    const next = tabAfterKey<TabId>(["a", "b", "c", "d"], t, e.key);
    if (next) { e.preventDefault(); setTab(next); }
  }
  const [keyLabState, setKeyLabState] = useState(getKeyLabState());
  useEffect(() => subscribeKeyLab(() => setKeyLabState(getKeyLabState())), []);

  // Read once; the address does not change under the page. Without ?seed= a seed is drawn for the visit and shown.
  const [pinned] = useState(() => seedFromLocation());
  const [seed] = useState(() => pinned ?? ((Math.random() * 4294967296) >>> 0));

  const take = (f: Field) => (e: ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.value;
    const v = Number(raw);
    if (raw === "" || !Number.isFinite(v) || v < f.min || v > f.max || (f.integer && !Number.isInteger(v))) return;
    setParams((p) => ({ ...p, [f.key]: f.scale ? v * f.scale : v }));
  };
  const takeLength = (e: ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.value;
    const v = Number(raw);
    if (raw !== "" && Number.isFinite(v) && v >= 0 && v <= LENGTH_MAX_KM) setLengthKm(v);
  };
  const shown = (f: Field) => {
    const v = params[f.key] as number;
    return f.scale ? Number((v / f.scale).toPrecision(12)) : v;
  };

  const lengths = useMemo(() => curveLengths(), []);
  const powers = useMemo(() => curvePowers(), []);
  const curves = useMemo(() => ({
    without: lengths.map((l) => rateAt(params, l, false)),
    with: lengths.map((l) => rateAt(params, l)),
  }), [lengths, params]);
  const byPower = useMemo(() => powers.map((dbm) => rateAt({ ...params, powerDbm: dbm }, coexLengthKm)), [powers, params, coexLengthKm]);
  const reach = useMemo(() => ({ without: maxDistanceKm(params, false), with: maxDistanceKm(params) }), [params]);
  const nullKey = useMemo(() => nullKeyExcessNoise(params, coexLengthKm), [params, coexLengthKm]);
  const topPower = useMemo(() => maxPowerDbm(params, coexLengthKm), [params, coexLengthKm]);
  const [ramanF, ramanB] = useMemo(() => ramanTerms(params, lengthKm), [params, lengthKm]);
  const [coexRamanF, coexRamanB] = useMemo(() => ramanTerms(params, coexLengthKm), [params, coexLengthKm]);
  const here = useMemo(() => ({ without: rateAt(params, coexLengthKm, false), with: rateAt(params, coexLengthKm) }), [params, coexLengthKm]);
  const fig4 = useMemo(() => ([0, 1, 38] as const).map((m) => ({
    m, read: QI_FIG4_READ[m], model: maxDistanceKm({ ...QI2010_FIG4, forwardChannels: m }),
  })), []);
  const qiReceiver = sameReceiver(params, QI2010_FIG4);

  const link = useMemo(() => linkAt(params, lengthKm, withClassical), [params, lengthKm, withClassical]);
  const run = useCvRun(link, settings, seed, speedMs);
  // Tab B: the second independent unidirectional link, Bob to Alice on fibre 2, with its own seed and length.
  // Not a multiple of the constant that blockSeed counts blocks with: some seeds gave both links the same blocks, one apart.
  const seedBA = checkSeed(seed);
  const linkBA = useMemo(() => linkAt(params, lengthBA, withClassical), [params, lengthBA, withClassical]);
  const runB = useCvRun(linkBA, settings, seedBA, speedMs);
  // What a block discloses for parameter estimation, which Qdist carries on the layered figure; both links share it.
  const disclosed = blockSplit(settings, link.detection).disclosed;
  const twoWay = useMemo(() => twoWaySummary(twoWayParams), [twoWayParams]);
  // Tab C: the protocol's stages, a tick each at the run's speed; its values are the model's, at the power set.
  const stages = useMemo(() => twoWayStages(twoWayParams, params, twoWay), [twoWayParams, params, twoWay]);
  const stageRun = useStageRun(JSON.stringify([twoWayParams, params]), speedMs);
  const stageNow = stageAt(stageRun.state.ticks, stages.length);
  const stageLit = stageNow.index >= 0 ? stages[stageNow.index] : null;
  // The page's one status, and what its figures may do.
  const status = pageRunStatus([
    { running: run.state.running, progress: run.state.blocks },
    { running: runB.state.running, progress: runB.state.blocks },
    { running: stageRun.state.running, progress: stageRun.state.ticks },
  ]);
  const motion = figureMotion(status, action, reduced);
  // A figure moves once its own run has gone a step since the button was pressed: while running, any new step (a change
  // of parameters starts a run over at 0, and it goes on); after a Step, only the step taken, not a run set anew.
  const motionOf = (count: number, at: number): FigureMotion =>
    (motion === "run" && count !== at) || (motion === "step" && count > at) ? motion : "still";
  const motionA = motionOf(run.state.blocks, pressedAt.a);
  const motionBA = motionOf(runB.state.blocks, pressedAt.ba);
  const motionBoth = motionOf(run.state.blocks + runB.state.blocks, pressedAt.a + pressedAt.ba);
  const motionC = motionOf(stageRun.state.ticks, pressedAt.c);
  const blockAt = (s: typeof run.state) => (s.last ? `block ${s.last.index + 1}` : null);
  const statusA = runStatusLine(status, blockAt(run.state), run.state.error);
  const statusB = runStatusLine(status, run.state.last || runB.state.last
    ? `${blockAt(run.state) ?? "no block"} (Alice to Bob), ${blockAt(runB.state) ?? "no block"} (Bob to Alice)` : null,
    run.state.error ?? runB.state.error);
  const statusC = runStatusLine(status, stageLit
    ? `cycle ${stageNow.cycle}, stage ${stageNow.stage} of ${stages.length}: ${stageLit.title}` : null);
  // Every block of the run is counted into the Key Lab's pool once, whichever tab is shown; a Reset starts the pool over.
  const wasBlocks = useRef(run.state.blocks);
  useEffect(() => {
    if (run.state.blocks >= 1 && run.state.last) updateKeyLab((s) => addBlockKeys(s, seed, run.state.blocks, run.state.last!.finalBits));
  }, [run.state.blocks, run.state.last, seed]);
  useEffect(() => {
    if (wasBlocks.current > 0 && run.state.blocks === 0) updateKeyLab(() => EMPTY_KEYLAB);
    wasBlocks.current = run.state.blocks;
  }, [run.state.blocks]);
  const runRaman = withClassical ? ramanF + ramanB : 0;

  // The what-if powers' sentences, for the logs: what each power per channel would do at this length.
  const { states } = useMemo(() => ramanStates(params, coexLengthKm), [params, coexLengthKm]);
  const steps = useMemo(() => ramanSteps(params, states), [params, states]);

  const channels = params.forwardChannels + params.backwardChannels;
  const powerAxis = params.powerReference === "launch"
    ? "Power per classical channel at its launch (dBm)" : "Power per classical channel at the far end (dBm)";

  function csvRows() {
    return lengths.map((l, i) => {
      const [f, b] = ramanTerms(params, l);
      return {
        length_km: l,
        rate_without_classical_bits_per_symbol: curves.without[i],
        rate_with_classical_bits_per_symbol: curves.with[i],
        raman_forward_snu_at_input: f,
        raman_backward_snu_at_input: b,
        plob_bound_bits_per_use: l === 0 ? "" : plobBound(fibreTransmittance(params.alphaDbPerKm, l)),
        ...params,
      };
    });
  }
  function optionColumns(r: typeof run.state.history[number]) {
    return {
      // The receiver model's columns, only with it on: the run without it saves what it saved before.
      ...(settings.receiver?.on && r.check ? {
        receiver_linear_range_root_snu: settings.receiver.linearRange, receiver_offset_root_snu: settings.receiver.offset,
        receiver_added_noise_snu: settings.receiver.addedNoise, excess_noise_simulated_snu: r.check.trueXi ?? "",
        check_values: r.check.values, check_outside: r.check.outside, check_discarded: r.check.flagged,
        rate_without_check_bits_per_symbol: r.check.uncheckedRate ?? "", bits_without_check: r.check.uncheckedBits ?? "",
      } : {}),
      // The phase model's columns, only with it on, as the receiver's are.
      ...(settings.phase?.on && r.phase ? {
        phase_linewidth_hz: settings.phase.linewidthHz, phase_symbol_rate_hz: settings.phase.symbolRateHz,
        phase_pilot_interval_symbols: settings.phase.pilotInterval, phase_pilot_photons: settings.phase.pilotPhotons,
        phase_pilots_averaged: settings.phase.pilotsAveraged, residual_phase_variance_rad2: r.phase.vEst,
        residual_phase_drift_rad2: r.phase.vDrift, residual_phase_estimation_rad2: r.phase.vError,
        phase_excess_noise_snu: r.phase.xiPhase, excess_noise_with_phase_snu: r.phase.trueXi,
      } : {}),
    };
  }
  function runRows() {
    return run.state.history.map((r) => ({
      block: r.n,
      transmittance_estimate: r.transmittance, transmittance_min: r.transmittanceMin, transmittance_max: r.transmittanceMax,
      excess_noise_estimate_snu: r.xi, excess_noise_min_snu: r.xiMin ?? "", excess_noise_max_snu: r.xiMax ?? "",
      beta_i_ab_bits_per_symbol: r.betaIAb, holevo_bound_worst_case_bits_per_symbol: r.chiWorst ?? "",
      finite_size_term_bits_per_symbol: r.delta, rate_bits_per_symbol: r.rate, final_bits: r.finalBits,
      no_key_because: r.reason ?? "",
      all_blocks_transmittance_estimate: r.pooledTransmittance, all_blocks_excess_noise_estimate_snu: r.pooledXi,
      seed, length_km: lengthKm, with_classical_channels: withClassical,
      ...link, block_symbols: settings.blockSymbols, disclosed_fraction: settings.disclosedFraction,
      eps_pe: settings.epsPe, eps_smooth: settings.epsSmooth, eps_pa: settings.epsPa,
      ...optionColumns(r),
    }));
  }
  function twoLinkRows() {
    const rows = (hist: typeof run.state.history, linkOf: RunLink, seedOf: number, km: number, lane: string) =>
      hist.map((r) => ({
        lane, block: r.n, length_km: km, seed: seedOf, transmittance_estimate: r.transmittance,
        excess_noise_estimate_snu: r.xi, rate_bits_per_symbol: r.rate, final_bits: r.finalBits,
        beta_i_ab_bits_per_symbol: r.betaIAb, finite_size_term_bits_per_symbol: r.delta,
        no_key_because: r.reason ?? "", ...linkOf, block_symbols: settings.blockSymbols,
        disclosed_fraction: settings.disclosedFraction, eps_pe: settings.epsPe, eps_smooth: settings.epsSmooth,
        eps_pa: settings.epsPa, ...optionColumns(r),
      }));
    return [
      ...rows(run.state.history, link, seed, lengthKm, "Alice to Bob (fibre 1)"),
      ...rows(runB.state.history, linkBA, seedBA, lengthBA, "Bob to Alice (fibre 2)"),
    ];
  }
  function twoWayRows() {
    const s = twoWay;
    return [
      { quantity: "T", value: s.T, ...twoWayParams },
      { quantity: "chi", value: s.chi, ...twoWayParams },
      { quantity: "eta_aa", value: s.eta.aa, ...twoWayParams },
      { quantity: "eta_ab", value: s.eta.ab, ...twoWayParams },
      { quantity: "eta_ba", value: s.eta.ba, ...twoWayParams },
      { quantity: "eta_bb", value: s.eta.bb, ...twoWayParams },
      { quantity: "sigma_snu", value: s.sigmaSnu, ...twoWayParams },
      { quantity: "z", value: s.bounds.z, ...twoWayParams },
      { quantity: "t_min", value: s.bounds.tMin, ...twoWayParams },
      { quantity: "sigma_max2", value: s.bounds.sigmaMax2, ...twoWayParams },
      { quantity: "iab", value: s.iab, ...twoWayParams },
      { quantity: "delta", value: s.delta, ...twoWayParams },
      { quantity: "ideal_VB2", value: s.ideal.VB2, ...twoWayParams },
      { quantity: "ideal_VA2", value: s.ideal.VA2, ...twoWayParams },
      { quantity: "fan_VB2", value: s.fan.VB2, ...twoWayParams },
      { quantity: "fan_VA2", value: s.fan.VA2, ...twoWayParams },
      { quantity: "holevo_ideal_entropy_E", value: s.holevoIdeal ? s.holevoIdeal.entropyE : null, ...twoWayParams },
      { quantity: "holevo_ideal_entropy_cond", value: s.holevoIdeal ? s.holevoIdeal.entropyCond : null, ...twoWayParams },
      { quantity: "holevo_ideal_bound", value: s.holevoIdeal ? s.holevoIdeal.holevo : null, ...twoWayParams },
      { quantity: "holevo_fan_entropy_E", value: s.holevoFan ? s.holevoFan.entropyE : null, ...twoWayParams },
      { quantity: "holevo_fan_entropy_cond", value: s.holevoFan ? s.holevoFan.entropyCond : null, ...twoWayParams },
      { quantity: "holevo_fan_bound", value: s.holevoFan ? s.holevoFan.holevo : null, ...twoWayParams },
      { quantity: "ideal_asymptotic_rate", value: s.idealRate, ...twoWayParams },
      { quantity: "finite_size_key_rate", value: s.finiteRate, ...twoWayParams },
    ];
  }
  function runLog(): string {
    return [
      "# CV-QKD Lab: a run of GG02 and its key rate next to classical channels (a simulation and a model; nothing here is measured)",
      `# generated: ${new Date().toISOString()}`,
      ...runLogLines(run.state, link, settings, lengthKm, seed, pinned !== null, run.engine),
      "",
      "# The curves and the what-if powers",
      `# parameters: ${JSON.stringify(params)}`,
      `# longest fibre with key, this model (km): without classical channels ${reachText(reach.without)}, with them ${reachText(reach.with)}`,
      `# at ${coexLengthKm} km: Raman noise ${fmtNoise(coexRamanF)} (with) + ${fmtNoise(coexRamanB)} (against) SNU at the input; `
        + `the key ends at ${nullKey === null ? "no excess noise (no key)" : fmtNoise(nullKey)}; `
        + `highest power per channel with key ${topPower === null ? "none" : `${topPower.toFixed(2)} dBm`}`,
      "",
      ...steps.map((s, i) => `step ${i + 1}: ${s.text}`),
      "",
      "# The two independent links (tab B)",
      `# fibre 1 Alice to Bob: length ${lengthKm} km, seed ${seed}, blocks ${run.state.blocks}, store bits ${run.state.storeBits}`,
      `# fibre 2 Bob to Alice: length ${lengthBA} km, seed ${seedBA}, blocks ${runB.state.blocks}, store bits ${runB.state.storeBits}`,
      "",
      "# The improved two-way CV-QKD protocol in continuous-mode form (tab C)",
      `# parameters: ${JSON.stringify(twoWayParams)}`,
      `# T ${twoWay.T}, chi ${twoWay.chi}, eta_ab ${twoWay.eta.ab}, sigma_SNU ${twoWay.sigmaSnu}, I_AB ${twoWay.iab}, delta ${twoWay.delta}`,
      `# t_min ${twoWay.bounds.tMin}, sigma_max2 ${twoWay.bounds.sigmaMax2}; reported points (authors' reported results, not computed): ideal ${TWO_WAY_REPORTED.idealMaxKm} km, practical ${TWO_WAY_REPORTED.practicalMaxKm} km, one-way ${TWO_WAY_REPORTED.oneWayMaxKm} km`,
      "# the stage run: each stage's values are the closed-form model's at these parameters (no symbols drawn; no per-block Monte Carlo)",
      `# status: ${statusC}`,
      ...tabCLogLines(stageRun.state.ticks, stages),
      "",
    ].join("\n");
  }

  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };
  const fieldStyle = { fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column" as const, gap: 2, minWidth: 0 };
  const grid = { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 };
  const input = (f: Field) => (
    <label key={f.key} style={fieldStyle}>
      {f.label}
      <input aria-label={f.label} type="number" min={f.min} max={f.max} step={f.step} value={shown(f)} onChange={take(f)} />
    </label>
  );
  const logAxis = { type: "log" as const, gridcolor: colors.border, exponentformat: "e" as const };
  const layout = (x: string, y: string, range: [number, number]) => ({
    autosize: true, height: narrow ? 320 : 400, margin: { l: 70, r: 20, t: 16, b: 50 },
    paper_bgcolor: "rgba(0,0,0,0)", plot_bgcolor: "rgba(0,0,0,0)", font: { color: colors.textSec, size: 12 },
    xaxis: { title: { text: x }, gridcolor: colors.border, range },
    yaxis: { title: { text: y }, range: [-6, 1], ...logAxis },
    legend: { orientation: "h" as const, y: narrow ? -0.5 : -0.22 },
  });

  // The bar drives the three runs together: tab A's, tab B's second and tab C's stages.
  function pressed(next: RunAction) {
    setAction(next);
    setPressedAt({ a: run.state.blocks, ba: runB.state.blocks, c: stageRun.state.ticks });
  }
  function runAll() { pressed("run"); run.run(); runB.run(); stageRun.run(); }
  function pauseAll() { pressed("pause"); run.pause(); runB.pause(); stageRun.pause(); }
  function stepAll() { pressed("step"); run.step(); runB.step(); stageRun.step(); }
  function resetAll() { pressed("reset"); run.reset(); runB.reset(); stageRun.reset(); }
  const anyRunning = status === "running";
  const statusStyle = { fontSize: 12, color: colors.textPri, border: `1px solid ${colors.border}`, borderRadius: 6,
                        padding: "4px 8px", margin: "0 0 8px", overflowWrap: "anywhere" as const };
  // A status line per tab. It speaks when the run starts, pauses or stops, and not on every block: while running, the
  // block or stage after "Running" is drawn for the eye and hidden from assistive technology, whose live region keeps
  // the one word until the run stops (the run log under the figure has every step).
  const statusLine = (t: TabId, text: string) => {
    const said = text.startsWith("Running") ? "Running" : text;
    return (
      <div role="status" data-run-status={t} data-status={status} style={statusStyle}>
        <span>{said}</span>{said !== text && <span aria-hidden="true">{text.slice(said.length)}</span>}
      </div>
    );
  };

  // What the Raman noise assumes, for every tab that shows a result with it.
  const noiseNotes = (<>
    <div><b>The noise is Eve's, the receiver is not.</b> The Raman noise is counted as the eavesdropper's, as the
      strict assumption of ETSI GR QKD 003 section 5.2.5 counts all channel noise; the GG02 receiver's efficiency and
      electronic noise are trusted, which that clause asks a model to state, and this one does. Count them as Eve's
      too and every GG02 rate falls.</div>
    <div><b>One Raman coefficient, one loss.</b> Every classical channel scatters with the same coefficient into the
      quantum channel, which in fibre depends on the two wavelengths (Kumar et al. measured 1.5e-9 to 3.1e-9 per km
      per nm across the C band for a quantum channel at 1531.12 nm), and the fibre's loss is the same at every
      wavelength. Four-wave mixing, leakage through the demultiplexer, the lasers' sidebands, cross-phase modulation
      and amplifier noise are left out: Kumar et al. estimate each below the smallest system excess noise they could
      observe, 1e-3 SNU (their Appendix A), and Kawakami et al. found four-wave mixing negligible from 20 km on.</div>
    <div><b>Counting the noise.</b> The Raman light is counted in the mode the local oscillator selects, as Kumar et
      al. and Qi et al. count it. A receiver that also takes in its image band, as an RF heterodyne does, sees about
      twice that (Laudenbach et al. 2018, Eq. 9.63).</div>
  </>);

  return (
    <div>
      <PageHeader
        title="CV-QKD Lab (GG02: a run from symbols to key, and the key rate beside classical channels)"
        subtitle={<>Gaussian-modulated coherent states, GG02: four tabs. Tab A is a single-direction run, Alice to Bob,
          with the classical messages going back Bob to Alice and the keys assigned to the classical network's send and
          receive lanes; tab B is two independent unidirectional runs, Alice to Bob on fibre 1 and Bob to Alice on fibre
          2; tab C is the improved two-way CV-QKD protocol in continuous-mode form, where states go Bob to Alice and
          back; tab D is the single-direction key rate when classical channels share the fibre, against length and
          against the classical channels' power, with the results others report. The discrete-variable families are on{" "}
          <Link to="/qkd-protocols">/qkd-protocols</Link>, and the decoy-state BB84 rate at the running stack's
          parameters on <Link to="/physics">/physics</Link>.{" "}
          <E2eStepLink route="/cv-qkd" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Simulation, not measurement.</b> Everything here is a simulation in your browser of the formulas cited below. The
        run draws each block's symbols from a seeded random number generator, estimates the channel from them and
        computes a finite-size key rate under collective attacks: no light is sent, neither reconciliation nor privacy
        amplification is run, the reconciliation efficiency is an input, and the key store is a count of bits. Tab B runs
        two independent unidirectional links; tab C models the improved two-way protocol in continuous-mode form and
        computes the ideal and finite-size Holevo bounds (Eqs. (24)-(31)); Eq. (21)'s bracket and T_min = (t_min)^2
        make the finite-size covariance positive semidefinite, and Eq. (7) multiplies all three terms by n/N.
        Tab D's curves are a model: the asymptotic GG02
        key rate with reverse reconciliation under collective attacks, the receiver's efficiency and electronic noise
        trusted, and the Raman noise of the classical channels counted as the eavesdropper's, at the parameters shown.
        None of it is measured, a composable security proof, a prediction for any product or network, or a statement of
        conformance to any standard. The running stack's cvqkd backend uses a simpler form of the same rate, with neither
        the receiver's noise nor Raman noise, and no key from this page reaches it.
      </div>

      <div style={{ marginBottom: 12 }}>
        <ExportToolbar
          name={`cv-qkd-tab-${tab}`}
          hasRunControl
          logProvider={runLog}
          pngTargetSelector={tab === "a" ? (saved === "run" ? `#${CVQKD_RUN_SVG_ID}` : `#${FIBRE_LAYER_SVG_ID}-a`)
            : tab === "b" ? `#${CVQKD_TWO_LINK_SVG_ID}` : tab === "c" ? `#${CVQKD_TWO_WAY_SVG_ID}` : "#cvqkd-panel-d"}
          animated={tab !== "d"}
          jsonProvider={() => ({
            simulation: "runs and models computed in the browser from the formulas the page cites: nothing is measured, and no key is made",
            params, coexistence_length_km: coexLengthKm, coexistence_fibre: coexFibre, reach_km: { without: reachText(reach.without), with: reachText(reach.with) },
            null_key_excess_noise: nullKey, max_power_dbm: topPower,
            raman_at_length: { forward: coexRamanF, backward: coexRamanB }, what_if_powers: states, what_if_dbm: whatIf,
            run: {
              what: "a simulation: symbols drawn from a seeded generator, no key made",
              seed, seed_pinned: pinned !== null, computed_in: run.engine, link, settings,
              length_km: lengthKm, with_classical_channels: withClassical, block_with_estimators_at_their_expected_values: expectedFiniteRate(link, settings),
              blocks: run.state.blocks, blocks_with_key: run.state.keyed, store_bits: run.state.storeBits,
              keys_of_256_bits: run.state.keys, all_blocks_together: run.state.pooled, history: run.state.history,
              latest_block: run.state.last,
            },
            two_link: {
              what: "two independent unidirectional runs: Alice to Bob on fibre 1, Bob to Alice on fibre 2; no quantum state goes round a fibre",
              seed_ab: seed, seed_ba: seedBA, computed_in_ab: run.engine, computed_in_ba: runB.engine,
              length_ab_km: lengthKm, length_ba_km: lengthBA, link_ab: link, link_ba: linkBA, settings,
              blocks_ab: run.state.blocks, blocks_ba: runB.state.blocks, store_bits_ab: run.state.storeBits,
              store_bits_ba: runB.state.storeBits, history_ab: run.state.history, history_ba: runB.state.history,
              latest_block_ab: run.state.last, latest_block_ba: runB.state.last,
            },
            two_way: {
              what: "the improved two-way CV-QKD protocol in continuous-mode form: a model of Eqs. (8), (15), (17), (22)-(23), (24)-(25), (26)-(27), (29) and (39), (41) and the ideal and finite-size Holevo bounds Eqs. (42)-(49) of Sun et al., Symmetry 18, 382 (2026), doi:10.3390/sym18020382; Eq. (39)'s bracket and T_min = (t_min)^2 make the finite-size covariance positive semidefinite, and Eq. (16) multiplies all three terms by n/N; reported points are the authors' reported results",
              params: twoWayParams, summary: twoWay, reported: TWO_WAY_REPORTED,
              stage_run: {
                what: "the protocol's stages lit one a tick at the run's speed; each stage's values are the closed-form model's at these parameters, the same every cycle: no symbols are drawn and there is no per-block Monte Carlo of the two-way scheme",
                status: statusC, ticks: stageRun.state.ticks, cycle: stageNow.cycle, stage: stageNow.stage,
                stage_id: stageLit ? stageLit.id : null, stages,
              },
            },
          })}
          csvProvider={tab === "a" ? runRows : tab === "b" ? twoLinkRows : tab === "c" ? twoWayRows : csvRows}
        />
        {tab === "a" && (
        <label style={{ ...fieldStyle, marginTop: 6, maxWidth: 520 }}>
          {SAVED_LABEL}
          <select aria-label={SAVED_LABEL} value={saved} style={{ maxWidth: "100%", minWidth: 0 }}
                  onChange={(e) => setSaved(e.target.value as Saved)}>
            {(Object.keys(SAVED_NAMES) as Saved[]).map((k) => <option key={k} value={k}>{SAVED_NAMES[k]}</option>)}
          </select>
        </label>
        )}
      </div>

      {/* Tab D draws no run, so a press of Run there would show nothing. */}
      {tab !== "d" && (
      <div data-run-controls style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
        <Button onClick={runAll} disabled={anyRunning}
                title="Run the three runs: a block a tick on tabs A and B, a stage a tick on tab C">▶ Run</Button>
        <Button variant="secondary" onClick={pauseAll} disabled={!anyRunning}
                title="Pause the three runs where they are">⏸ Pause</Button>
        <Button variant="secondary" onClick={stepAll} disabled={anyRunning}
                title="One block of tab A's and tab B's runs and one stage of tab C's, then stop">⏭ Step</Button>
        <Button variant="ghost" onClick={resetAll} disabled={status === "stopped"}
                title="Back to before the runs' first step; the same seeds give the same blocks again">⏹ Reset</Button>
        <label style={{ fontSize: 12, color: colors.textSec, display: "flex", gap: 4, alignItems: "center", minWidth: 0 }}>
          Speed
          <select aria-label="Run speed" value={speedMs} onChange={(e) => setSpeedMs(Number(e.target.value))}
                  style={{ maxWidth: "100%", minWidth: 0 }}>
            {RUN_SPEEDS.map((s) => <option key={s.ms} value={s.ms}>{s.label}</option>)}
          </select>
        </label>
      </div>
      )}

      <div role="tablist" aria-label="Which view of the CV-QKD Lab" style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
        {(["a", "b", "c", "d"] as const).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} id={`cvqkd-tab-${t}`} aria-controls={`cvqkd-panel-${t}`}
                  tabIndex={tab === t ? 0 : -1} onClick={() => setTab(t)}
                  onKeyDown={(e) => tabKey(e, t)}
                  style={{ fontSize: 12, padding: "4px 10px", borderRadius: 6, cursor: "pointer", border: `1px solid ${colors.border}`,
                           background: tab === t ? colors.panelDark : "transparent", color: tab === t ? colors.textPri : colors.textSec }}>
            {t === "a" ? "Single-direction CV-QKD + two-way classical communication"
              : t === "b" ? "Single-direction CV-QKD x 2 links (opposite directions)"
              : t === "c" ? "Two-way CV-QKD (two-way quantum layer)"
              : "Key rate and reported results"}
          </button>
        ))}
      </div>

      {tab === "a" && (
      <div role="tabpanel" id="cvqkd-panel-a" aria-labelledby="cvqkd-tab-a">
      {statusLine("a", statusA)}
      <CvQkdRunPanel
        params={params} lengthKm={lengthKm} link={link} raman={runRaman} settings={settings} onSettings={setSettings}
        withClassical={withClassical} onWithClassical={setWithClassical} speedMs={speedMs}
        seed={seed} pinned={pinned !== null} run={run} narrow={narrow} motion={motionA}
        linkInputs={<>
          <label style={fieldStyle}>
            Detection
            <select aria-label="Detection" value={params.detection} style={{ maxWidth: "100%", minWidth: 0 }}
                    onChange={(e) => setParams((p) => ({ ...p, detection: e.target.value as Detection }))}>
              {(Object.keys(DETECTION_NAMES) as Detection[]).map((d) => <option key={d} value={d}>{DETECTION_NAMES[d]}</option>)}
            </select>
          </label>
          {RECEIVER_FIELDS.map(input)}
          <label style={fieldStyle}>
            {LENGTH_LABEL}
            <input aria-label={LENGTH_LABEL} type="number" min={0} max={LENGTH_MAX_KM} step={0.1} value={lengthKm} onChange={takeLength} />
          </label>
        </>}
      />
        <CvQkdReconciliationTable narrow={narrow} />
        <Panel title="The QKD network by its layers, and the fibre under it (simulation)" style={{ marginBottom: 12 }}>
          <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.5, marginBottom: 8 }}>
            The layers of ITU-T Y.3800 Fig. 3, with the line names of ITU-T Y.3802. The quantum signal goes one way, Alice
            to Bob (Qqc); the classical messages go back, Bob to Alice (Qdist: the disclosed symbols and the reconciliation
            messages). This is not a two-way quantum channel. Keys go up from the QKD modules to the key managers (Kq-1)
            and leave the network only at Ak, to /tls, /e2e and the classical network's lanes below; the key flow's stores
            follow the SD-KMS testbed (Makris et al., Fig. 1). Under the layers, the fibre itself, with the classical
            channels that share it. Nothing is measured and nothing is sent.
          </div>
          <ScrollRegion aria-label="The QKD network's layers">
            <div style={{ minWidth: narrow ? 360 : 790 }}>
              <QkdnLayersFigure content={layersForTabA({ block: run.state.last, blocks: run.state.blocks, link, disclosed,
                                                          keys: liveKeys(keyLabState, run.state.blocks).length, settings: network })}
                                block={run.state.blocks} motion={motionA} periodMs={speedMs} narrow={narrow} />
            </div>
          </ScrollRegion>
          <FibreLayerPanel tab="a" params={params} onParams={setParams} whatIf={whatIf} onWhatIf={setWhatIf} narrow={narrow}
                           motion={motionA}
                           rows={[withRunNote(oneWayRow("a", `The fibre: the quantum signal Alice to Bob, ${lengthKm} km`, atPower(params, whatIf),
                                                        lengthKm, "Alice", "Bob", whatIf === null ? (run.state.last?.estimates.xi ?? null) : null),
                                              withClassical)]} />
        </Panel>
        <KeyLabSection lastBits={run.state.last?.finalBits ?? null} block={run.state.blocks} seed={seed} />
        <KeyDeliverySection block={run.state.blocks} />
        <ClassicalKeyAssignment block={run.state.blocks} settings={network} onSettings={setNetwork} />
      </div>
      )}

      {tab === "b" && (
      <div role="tabpanel" id="cvqkd-panel-b" aria-labelledby="cvqkd-tab-b">
        {statusLine("b", statusB)}
        <CvQkdTwoLinkPanel params={params} lengthAB={lengthKm} lengthBA={lengthBA} onLengthAB={setLengthKm}
                           onLengthBA={setLengthBA} linkAB={link} linkBA={linkBA} runAB={run} runBA={runB}
                           settings={settings} seedAB={seed} seedBA={seedBA} speedMs={speedMs} narrow={narrow}
                           motion={{ ab: motionA, ba: motionBA, both: motionBoth }} />
        <Panel title="The two links by their layers, and the two fibres under them (simulation)" style={{ marginBottom: 12 }}>
          <ScrollRegion aria-label="The QKD network's layers, two links">
            <div style={{ minWidth: narrow ? 360 : 790 }}>
              <QkdnLayersFigure content={layersForTabB({ blockAB: run.state.last, blockBA: runB.state.last, disclosed, beta: link.beta })}
                                block={run.state.blocks + runB.state.blocks} motion={motionBoth} periodMs={speedMs}
                                narrow={narrow} />
            </div>
          </ScrollRegion>
          <FibreLayerPanel tab="b" params={params} onParams={setParams} whatIf={whatIf} onWhatIf={setWhatIf} narrow={narrow}
                           motion={motionBoth}
                           rows={[
                             withRunNote(oneWayRow("ab", `Fibre 1: the quantum signal Alice to Bob, ${lengthKm} km`, atPower(params, whatIf), lengthKm,
                                                   "Alice", "Bob", whatIf === null ? (run.state.last?.estimates.xi ?? null) : null), withClassical),
                             withRunNote(oneWayRow("ba", `Fibre 2: the quantum signal Bob to Alice, ${lengthBA} km`, atPower(params, whatIf), lengthBA,
                                                   "Bob", "Alice", whatIf === null ? (runB.state.last?.estimates.xi ?? null) : null), withClassical),
                           ]} />
        </Panel>
      </div>
      )}

      {tab === "c" && (
      <div role="tabpanel" id="cvqkd-panel-c" aria-labelledby="cvqkd-tab-c">
        {statusLine("c", statusC)}
        <CvQkdTwoWayPanel params={twoWayParams} onParams={setTwoWayParams} stages={stages} ticks={stageRun.state.ticks}
                           periodMs={speedMs} motion={motionC} narrow={narrow} />
        <Panel title="The two-way link by its layers, and the fibre under it (simulation; this page's assumption)" style={{ marginBottom: 12 }}>
          <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.5, marginBottom: 8 }}>
            The paper gives no model of classical channels in the fibre. The fibre below uses this page's assumption, not
            the paper's: each leg takes the Raman noise of the channels running with it and against it, referred to its own
            input, and the rate is the ideal scenario's (perfect mode matching, asymptotic). A channel running Alice to Bob
            runs with the return leg and against the forward leg.
          </div>
          <ScrollRegion aria-label="The QKD network's layers, the two-way link">
            <div style={{ minWidth: narrow ? 360 : 790 }}>
              <QkdnLayersFigure content={layersForTabC({ TA: twoWayParams.TA, VB: twoWayParams.VB, m: twoWayParams.m, N: twoWayParams.N,
                                                          beta: twoWayParams.beta, stage: stageLit ? stageLit.id : null })}
                                block={stageRun.state.ticks}
                                motion={motionC} periodMs={speedMs} narrow={narrow} />
            </div>
          </ScrollRegion>
          <FibreLayerPanel tab="c" params={params} onParams={setParams} whatIf={whatIf} onWhatIf={setWhatIf} narrow={narrow}
                           motion={motionC}
                           rows={[roundTripRow("c", `The fibre, there and back: ${twoWayParams.lengthKm} km`, twoWayParams, atPower(params, whatIf))]} />
        </Panel>
      </div>
      )}

      <Panel title="The fibre and its classical channels" style={{ marginBottom: 12 }}>
        <div style={{ fontSize: 12, color: colors.textSec, marginBottom: 8, lineHeight: 1.5 }}>
          They start at those behind <a href={QI_ARXIV} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>Qi
          et al. (2010)</a>, Fig. 4: Table 2's fibre, and one classical channel at 0 dBm set at the fibre's far end. The
          receiver and the length are set with tab A's run, and tab D's curves use them too.
        </div>
        {tab === "d" && (<>
          <div style={{ fontSize: 12, color: colors.warn, marginBottom: 8, lineHeight: 1.5 }}>{COEX_ONE_WAY_NOTE}</div>
          <label style={{ ...fieldStyle, marginBottom: 8, maxWidth: 520 }}>
            {COEX_FIBRE_LABEL}
            <select aria-label={COEX_FIBRE_LABEL} value={coexFibre} style={{ maxWidth: "100%", minWidth: 0 }}
                    onChange={(e) => setCoexFibre(e.target.value === "ba" ? "ba" : "ab")}>
              <option value="ab">{`Fibre 1, Alice to Bob (${lengthKm} km), tab A's fibre`}</option>
              <option value="ba">{`Fibre 2, Bob to Alice (${lengthBA} km)`}</option>
            </select>
          </label>
        </>)}
        {tab === "c" && (
          <div style={{ fontSize: 12, color: colors.warn, marginBottom: 8, lineHeight: 1.5 }} data-coexistence-two-way-note>
            {COEX_TWO_WAY_NOTE}
          </div>
        )}
        <div style={grid}>
          {FIBRE_FIELDS.map(input)}
          <label style={fieldStyle}>
            The power is set
            <select aria-label="Where the power is set" value={params.powerReference} style={{ maxWidth: "100%", minWidth: 0 }}
                    onChange={(e) => setParams((p) => ({ ...p, powerReference: e.target.value as PowerReference }))}>
              {(Object.keys(REFERENCE_NAMES) as PowerReference[]).map((r) => <option key={r} value={r}>{REFERENCE_NAMES[r]}</option>)}
            </select>
          </label>
        </div>
        <Button variant="ghost" size="sm" onClick={() => {
          setParams({ ...PAGE_DEFAULTS }); setLengthKm(PAGE_LENGTH_KM); setSettings({ ...RUN_DEFAULTS }); setWithClassical(true);
        }}>
          Back to the published parameters
        </Button>
        {tab !== "d" && <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>{noiseNotes}</div>}
      </Panel>

      {tab === "d" && (
      <div role="tabpanel" id="cvqkd-panel-d" aria-labelledby="cvqkd-tab-d">
      <Panel title="Key rate against fibre length (asymptotic model)" style={{ marginBottom: 12 }}>
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(2, minmax(0, 1fr))"), gap: 12, marginBottom: 8 }}>
          <KPI value={reachText(reach.without)} label="Longest fibre with key, no classical channel, this model (km)" />
          <KPI value={reachText(reach.with)} label="Longest fibre with key, with the classical channels set above, this model (km)" />
        </div>
        <Plot
          data={[
            {
              x: lengths, y: curves.without.map((r) => (r > 0 ? r : null)), type: "scatter" as const, mode: "lines" as const,
              name: "No classical channel", line: { color: colors.accent, width: 2 },
              hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
            },
            {
              x: lengths, y: curves.with.map((r) => (r > 0 ? r : null)), type: "scatter" as const, mode: "lines" as const,
              name: "With the classical channels set above", line: { color: colors.warn, width: 2, dash: "dot" as const },
              hovertemplate: "%{x} km: %{y:.3e} bits per symbol<extra>%{fullData.name}</extra>",
            },
            {
              x: lengths.slice(1), y: lengths.slice(1).map((l) => plobBound(fibreTransmittance(params.alphaDbPerKm, l))),
              type: "scatter" as const, mode: "lines" as const, name: "Repeaterless bound, fibre only",
              line: { color: colors.textMute, width: 2, dash: "dash" as const },
              hovertemplate: "%{x} km: %{y:.3e} bits per channel use<extra>%{fullData.name}</extra>",
            },
            ...(qiReceiver ? [{
              x: QI_FIG4_RATES_READ.map(([l]) => l), y: QI_FIG4_RATES_READ.map(([, r]) => r),
              type: "scatter" as const, mode: "markers" as const, name: "Qi et al. (2010), Fig. 4, read from the figure",
              marker: { color: colors.textPri, size: 9, symbol: "circle-open" as const },
              hovertemplate: "%{x} km: %{y:.3e}, read from Fig. 4<extra></extra>",
            }] : []),
          ]}
          layout={layout("Fibre length (km)", "Secret-key rate (bits per symbol)", [0, CURVE_MAX_KM])}
          config={PLOT_CONFIG}
          style={{ width: "100%" }}
          useResizeHandler
        />
        <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>
          <b>This model against its source.</b> At Qi et al.'s parameters, where each of their Fig. 4's curves ends, read from
          the figure to a tenth of a kilometre, and where this model's ends. The open circles above are their curve without
          classical channels, read at 10, 20 and 30 km; they show when the receiver set with tab A's run is theirs.
        </div>
        <ScrollRegion aria-label="This model against Qi et al. Fig. 4" style={{ marginTop: 6 }}>
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, minWidth: narrow ? 420 : undefined }}>
            <thead>
              <tr>{["Classical channels at 0 dBm, far end", "Fig. 4, read (km)", "This model (km)"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {fig4.map((r) => (
                <tr key={r.m}><td style={cell}>{r.m}</td><td style={cell}>{r.read.toFixed(2)}</td><td style={cell}>{r.model.toFixed(2)}</td></tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>

      <Panel title={`Key rate against the classical channels' power, at ${coexLengthKm} km`} style={{ marginBottom: 12 }}>
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(3, minmax(0, 1fr))"), gap: 12, marginBottom: 8 }}>
          <KPI value={topPower === null ? "none" : topPower.toFixed(2)}
               label={`Highest power per channel with key at ${coexLengthKm} km, this model (dBm)`} />
          <KPI value={nullKey === null ? "no key" : fmtNoise(nullKey)}
               label={`Excess noise at which the key ends at ${coexLengthKm} km (SNU, at the input)`} />
          <KPI value={fmtNoise(coexRamanF + coexRamanB)}
               label={`Raman noise at ${coexLengthKm} km at the power set above (SNU, at the input)`} />
        </div>
        {channels === 0 && (
          <div style={{ fontSize: 12, color: colors.textSec, marginBottom: 8 }}>
            No classical channel is set, so the power changes nothing here: the curve is flat.
          </div>
        )}
        <Plot
          data={[{
            x: powers, y: byPower.map((r) => (r > 0 ? r : null)), type: "scatter" as const, mode: "lines" as const,
            name: `At ${coexLengthKm} km`, line: { color: colors.warn, width: 2 },
            hovertemplate: "%{x} dBm: %{y:.3e} bits per symbol<extra></extra>",
          }]}
          layout={{
            ...layout(powerAxis, "Secret-key rate (bits per symbol)", [POWER_MIN_DBM, POWER_MAX_DBM]),
            // ETSI GS QKD 012's two multiplexed layouts read by power, and the power set below.
            shapes: [
              { type: "rect" as const, xref: "x" as const, yref: "paper" as const, x0: POWER_MIN_DBM, x1: 0, y0: 0, y1: 1,
                fillcolor: "rgba(124,92,255,0.08)", line: { width: 0 }, layer: "below" as const },
              { type: "rect" as const, xref: "x" as const, yref: "paper" as const, x0: 0, x1: POWER_MAX_DBM, y0: 0, y1: 1,
                fillcolor: "rgba(245,166,35,0.08)", line: { width: 0 }, layer: "below" as const },
              { type: "line" as const, xref: "x" as const, yref: "paper" as const, x0: params.powerDbm, x1: params.powerDbm, y0: 0, y1: 1,
                line: { color: colors.textSec, width: 1, dash: "dot" as const } },
            ],
            annotations: [
              { x: POWER_MIN_DBM / 2, y: 1, xref: "x" as const, yref: "paper" as const, yanchor: "top" as const, showarrow: false,
                text: narrow ? "QKD-only (5.3.2)" : "QKD-only multiplexed (ETSI GS QKD 012, 5.3.2)", font: { size: 11, color: colors.textMute } },
              { x: POWER_MAX_DBM / 2, y: 1, xref: "x" as const, yref: "paper" as const, yanchor: "top" as const, showarrow: false,
                text: narrow ? "fully (5.3.3)" : "fully multiplexed (5.3.3)", font: { size: 11, color: colors.textMute } },
              { x: params.powerDbm, y: 0, xref: "x" as const, yref: "paper" as const, yanchor: "bottom" as const, xanchor: "left" as const,
                showarrow: false, text: "set", font: { size: 11, color: colors.textSec } },
            ],
          }}
          config={PLOT_CONFIG}
          style={{ width: "100%" }}
          useResizeHandler
        />
        <div style={{ fontSize: 11, color: colors.textMute, marginTop: 4 }} data-power-regimes>
          The shaded halves read the power as ETSI GS QKD 012 (V1.1.1, 2019) describes the two multiplexed layouts: below 0 dBm,
          a QKD operator's own distillation channel (section 5.3.2, QKD-only multiplexed); at 0 dBm or more, external WDM
          traffic (section 5.3.3, fully multiplexed). A reading of the power only: the standard sorts the layouts by who runs
          the channels, and prescribes no direction. The dotted line is the power set above.
        </div>
        <p style={{ fontSize: 12, color: colors.textPri, lineHeight: 1.6, margin: "6px 0" }}>
          Key rate at {coexLengthKm} km: {fmtRate(here.without)} without the classical channels, {fmtRate(here.with)} with them. The excess
          noise with them is {fmtNoise(params.xi0 + coexRamanF + coexRamanB)} SNU, referred to the channel input.
        </p>
        <details>
          <summary style={{ fontSize: 12, color: colors.textSec, cursor: "pointer" }}>The excess noise, part by part</summary>
        <ScrollRegion aria-label="Excess noise at this length" style={{ marginTop: 6 }}>
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, minWidth: narrow ? 420 : undefined }}>
            <thead><tr>{[`At ${coexLengthKm} km, referred to the channel input`, "SNU"].map((h) => <th key={h} style={head}>{h}</th>)}</tr></thead>
            <tbody>
              <tr><td style={cell}>The system's own excess noise</td><td style={cell}>{fmtNoise(params.xi0)}</td></tr>
              <tr><td style={cell}>Raman noise from the channels running with the signal</td><td style={cell}>{fmtNoise(coexRamanF)}</td></tr>
              <tr><td style={cell}>Raman noise from the channels running against it</td><td style={cell}>{fmtNoise(coexRamanB)}</td></tr>
              <tr><td style={cell}>Total</td><td style={cell}>{fmtNoise(params.xi0 + coexRamanF + coexRamanB)}</td></tr>
              <tr><td style={cell}>The excess noise at which the key ends</td><td style={cell}>{nullKey === null ? "no key even without it" : fmtNoise(nullKey)}</td></tr>
              <tr><td style={cell}>Key rate, without and with the classical channels</td>
                <td style={cell}>{fmtRate(here.without)}; {fmtRate(here.with)}</td></tr>
            </tbody>
          </table>
        </ScrollRegion>
        </details>
      </Panel>

      <Panel title="Read these together" style={{ marginBottom: 12 }}>
        <div style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6 }}>
          {noiseNotes}
          <div><b>Standards.</b> No ETSI or ITU-T document sets a launch power, a channel plan or a Raman budget for QKD in a
            shared fibre. <a href={ETSI_012} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>ETSI GS QKD
            012</a> (2019) section 5.3.3 names Raman noise from external channels at about 0 dBm or more as what a fully
            multiplexed layout must cope with, and <a href={ETSI_003} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>ETSI
            GR QKD 003</a> (2018) is the clause above. Nothing here is a claim of conformance to either.</div>
          <div style={{ color: colors.textMute }}>
            Sources: Fossier et al., J. Phys. B 42, 114014 (2009), and Qi et al., New J. Phys. 12, 103042 (2010), for the
            rate; Kumar, Qin and Alléaume, New J. Phys. 17, 043027 (2015), for the Raman noise; Hajomer et al., Phys. Rev.
            Lett. 135, 170804 (2025), for the heterodyne check; Pirandola et al., Nat. Commun. 8, 15043 (2017), for the bound.
            Derivation and checks: docs/keyrate.md, section 10.
          </div>
        </div>
      </Panel>

      <Panel title="Reported results, with their conditions" style={{ marginBottom: 12 }}>
        <p style={{ fontSize: 12, color: colors.textPri, lineHeight: 1.6, margin: "0 0 6px" }}>
          {REPORTED.length} results others report, five from experiments and one from a simulation. Those with a key rate go from
          0.49 kbit/s over 75 km (Gaussian modulation, finite size) to 986 kbit/s over 20 km (discrete modulation).
        </p>
        <details>
          <summary style={{ fontSize: 12, color: colors.textSec, cursor: "pointer" }}>The {REPORTED.length} results, one by one, with their conditions and sources</summary>
        <ScrollRegion aria-label="Reported CV-QKD results beside classical channels">
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? 760 : undefined }}>
            <thead>
              <tr>{["Who", "What", "Result, as reported", "Source"].map((h) => <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {REPORTED.map((r) => (
                <tr key={r.url}>
                  <td style={{ ...cell, color: colors.textPri }}>{r.who}</td>
                  <td style={cell}>{r.what}</td>
                  <td style={cell}>{r.result}</td>
                  <td style={cell}><a href={r.url} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{r.ref}</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        </details>
        <div style={{ fontSize: 11, color: colors.textMute, marginTop: 6 }}>
          Selected on 2026-12-11 from what could be read at the source, and not a ranking: protocols, receivers, fibres and
          key lengths differ, and none of these is computed by this page except where the table above says so. Check the
          source before repeating a number.
        </div>
        <CvQkdReportedData narrow={narrow} />
        <CvHybridChannel />
        <RamanDirections />
        <CvExperimentPanel narrow={narrow} />
        <CvFlowPanel />
      </Panel>
      </div>
      )}
    </div>
  );
}
