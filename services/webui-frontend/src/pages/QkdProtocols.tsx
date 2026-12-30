import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Link, useSearchParams } from "react-router";
import Plot from "react-plotly.js";
import Button from "../components/Button";
import ExportToolbar from "../components/ExportToolbar";
import FieldExperimentsPanel from "../components/FieldExperimentsPanel";
import TwinFieldPanel from "../components/TwinFieldPanel";
import { GG02_SVG_ID } from "../components/Gg02RoundSvg";
import KPI from "../components/KPI";
import E2eStepLink from "../components/E2eStepLink";
import PageHeader from "../components/PageHeader";
import Panel from "../components/Panel";
import QkdCompareView, { COMPARE_FIGURE_ID } from "../components/QkdCompareView";
import QkdCvView from "../components/QkdCvView";
import QkdRoundSvg, { placePhoton } from "../components/QkdRoundSvg";
import { PART_EDGES } from "../components/RunStatusStrip";
import ScrollRegion from "../components/ScrollRegion";
import { cell, colors } from "../lib/commonStyles";
import { narrowColumns, useNarrowLayout, usePrefersReducedMotion, FIGURE_MIN_PX } from "../lib/layout";
import { PLOT_CONFIG } from "../lib/plotConfig";
import type { CvParams } from "../lib/sim/cvqkdWdm";
import {
  PUBLISHED_RATE_PARAMS, fibreTransmittance, maxDistanceKm, plobBound, reachText,
  type RateParams, type RateProtocol,
} from "../lib/sim/protocolRates";
import { curveMarks, DV_CURVE_SYMBOLS, CV_VIEW_DEFAULTS, DEFAULT_FINITE_SIGNALS, DEFAULT_ROUND_SPEED_MS, DV_CURVE_COLOURS, DV_CURVE_MAX_KM, DV_CURVE_NAMES,
  DV_CURVE_STEP_KM, FINITE_SIGNALS, QKD_VIEWS, RATE_PROTOCOLS, ROUND_PLAY_SHARE, ROUND_SPEEDS, VIEW_PARAM, VIEW_TABS,
  dvCurves, dvFiniteRates, dvLengths, dvReach, queryForView, viewAfterKey, viewFromQuery,
  type DvFiniteCurves, type QkdView, type ViewExports,
} from "../lib/sim/qkdFamilies";
import { OPTICS, photonsAt } from "../lib/sim/roundOptics";
import {
  PROTOCOL_NAMES, ROUND_PARTS, partAt, playRound, seededDraw, stateLabel,
  type Round, type RoundProtocol,
} from "../lib/sim/qkdRounds";
import { seedFromLocation } from "../lib/sim/runSeed";

/**
 * QKD Protocols, in three views that a switch under the banner chooses between
 * and `?view=` names, so a view can be linked:
 *
 *   dv       discrete variable: one idealised round of BB84, BBM92 or MDI-QKD at a
 *            time, the key-rate curves of the same three, asymptotic and for a
 *            finite number of signals, and the families compared with the
 *            conditions of each result. A bare /qkd-protocols shows this view;
 *   cv       continuous variable: one idealised round of GG02 at a time and its
 *            asymptotic key rate with a homodyne or a heterodyne receiver, as
 *            /cv-qkd's curves compute it (components/QkdCvView.tsx); /cv-qkd's run,
 *            block by block with a finite-size rate, is on that page alone;
 *   compare  both families' curves on the same axes, with what each assumes and
 *            what differs between them (components/QkdCompareView.tsx).
 *
 * Only the chosen view is drawn. Everything here is computed in the browser, and
 * the page makes no request of its own (exports excepted, as on every page). The
 * banner says what it is before anything runs, in every view. docs/keyrate.md
 * section 9 derives the discrete-variable curves, section 9.6 the one input
 * that is this page's own, an MDI relay that fakes announcements, and section 9.8
 * the finite rates; section 10.1 derives GG02's rate. lib/sim/qkdFamilies.ts is the one place the curves of all
 * three views are computed.
 */

/** Rounds kept in the table. No total is kept: this is not a key generator. */
const ROUNDS_SHOWN = 10;
/** What the figure of a round shows and leaves out, under it. */
const OPTICS_NOTE: Record<RoundProtocol, string> = {
  bb84: "PolM is a polarization modulator: Alice's sets the state, Bob's chooses the basis he measures in. PBS is a polarizing beam splitter, SPD0 and SPD1 are single-photon detectors for the bits 0 and 1. The figure has sending and receiving in two rows, without the fibre between them, and writes SPD once for both detectors.",
  bbm92: "PDC is the source, parametric down-conversion; PC, a polarization controller, chooses the basis; DA0, DA1, DB0 and DB1 are detectors for the bits 0 and 1. The pair of this round is (HH + VV)/\u221a2, whose two results agree in both bases. The paper's source makes (HV \u2212 VH)/\u221a2, whose results are opposite, so that one side has to flip its bit.",
  mdi: "WCP is a source of weak coherent pulses, here one photon each; Pol-M sets the polarization; Decoy-IM would vary the intensity and does nothing in this round. Behind the beam splitter a photon is drawn where one is found: the relay cannot tell whose it is.",
};
/** The table's width below the shell's breakpoint; its own box scrolls past that. */
const NARROW_ROUNDS_TABLE_MIN_PX = 560;
const NARROW_FAMILIES_TABLE_MIN_PX = 800;

/** The one panel the switch controls: whichever view is drawn. */
const VIEW_PANEL_ID = "qkd-view";
/** What the PNG export takes in each view: the round's drawing, or the comparison's chart with its statement. */
const PNG_TARGET: Record<QkdView, string> = {
  dv: "#qkd-round-svg", cv: `#${GG02_SVG_ID}`, compare: `#${COMPARE_FIGURE_ID}`,
};
const EXPORT_NAME: Record<QkdView, string> = {
  dv: "qkd-protocols", cv: "qkd-protocols-cv", compare: "qkd-protocols-compare",
};

/** The page's inputs with the values that mean something: two of them are probabilities, and no code corrects errors with f below 1. */
const FIELDS: { key: keyof RateParams; label: string; step: number; min: number; max: number }[] = [
  { key: "alphaDbPerKm", label: "Fibre loss (dB/km)", step: 0.01, min: 0, max: 10 },
  { key: "etaD", label: "Detector efficiency", step: 0.005, min: 0, max: 1 },
  { key: "pd", label: "Background per detector, per pulse", step: 1e-6, min: 0, max: 1 },
  { key: "eD", label: "Misalignment error", step: 0.001, min: 0, max: 0.5 },
  { key: "f", label: "Error-correction inefficiency", step: 0.01, min: 1, max: 5 },
];

/**
 * p_f, how often MDI-QKD's relay announces a result that did not happen, per pair
 * of pulses: this page's model of a dishonest relay, on the MDI curve only
 * (docs/keyrate.md section 9.6). The values are tools/protocol_rates.py's
 * PAGE_FAKE_RATES, whose reach its golden file pins; they are written out as
 * strings because String(1e-6) is "0.000001".
 */
const FAKE_RATES: { value: string; label: string }[] = [
  { value: "0", label: "0, an honest relay" },
  { value: "1e-7", label: "1e-7" },
  { value: "1e-6", label: "1e-6" },
  { value: "1e-5", label: "1e-5" },
  { value: "1e-4", label: "1e-4" },
];
const FAKE_RATE_LABEL = "Fake announcements by the MDI relay, per pulse pair (p_f)";
const SIGNALS_LABEL = "Signals sent, for the dotted finite-key curves";
/** How long the search for the finite rates may hold the page before it gives way; one length more may follow. */
const FINITE_SLICE_MS = 8;

/**
 * The discrete-variable families, each result with its conditions. Selected, and not
 * a ranking. GG02 was a line of this table until 2026-12-13, worded as its 2002
 * paper analysed it (individual attacks, a line transmission above 50 %), while
 * /cv-qkd drew its rate under collective attacks with reverse reconciliation: the
 * continuous-variable view now has it, at /cv-qkd's level.
 */
const FAMILIES: { name: string; trust: string; scaling: string; results: { text: string; ref: string; url: string }[] }[] = [
  {
    name: "Prepare and measure: BB84 with decoy states",
    trust: "The source and the detectors are characterised and trusted. Decoy states bound the single-photon contribution of weak coherent pulses.",
    scaling: "About the channel transmittance, with decoy states",
    results: [
      { text: "421.1 km of ultralow-loss fibre, 71.9 dB: 0.25 bit/s, finite key at 1e-9, a three-state one-decoy protocol at 2.5 GHz", ref: "Boaron et al., PRL 121, 190502 (2018)", url: "https://arxiv.org/abs/1807.03222" },
      { text: "10 km of standard fibre: 115.8 Mbit/s (read from the abstract)", ref: "Li et al., Nat. Photon. 17, 416 (2023)", url: "https://doi.org/10.1038/s41566-023-01166-4" },
    ],
  },
  {
    name: "Entanglement-based: E91, BBM92",
    trust: "The source may sit between the users and need not be trusted. BBM92 uses two bases and no Bell test, and is equivalent to BB84; E91 adds a CHSH test. The detectors are still trusted.",
    scaling: "About the channel transmittance, with the source in the middle (Ma, Fung and Lo, 2007)",
    results: [
      { text: "This site's Thuringia network on /protocol-lab restates a BBM92 chain's published rates", ref: "arXiv:2608.18869", url: "https://arxiv.org/abs/2608.18869" },
    ],
  },
  {
    name: "Measurement-device-independent: MDI-QKD",
    trust: "The measurement unit may be a black box. This targets attacks on the detectors only: the sources must still be trusted and characterised, and the labs shielded.",
    scaling: "The product of the two arms' transmittances, so linear in the whole channel. It does not beat the repeaterless bound",
    results: [
      { text: "404 km of ultralow-loss fibre: 3.2e-4 bit/s, 2,584 bits in three months, finite key", ref: "Yin et al., PRL 117, 190501 (2016)", url: "https://arxiv.org/abs/1606.06821" },
      { text: "442 km of ultralow-loss fibre: positive key (read from the abstract)", ref: "PRA 108, 022605 (2023)", url: "https://doi.org/10.1103/PhysRevA.108.022605" },
      { text: "30 km of deployed fibre in Hefei, 9.2 dB: 16.9 bit/s over 18.2 h, finite key", ref: "Tang et al., IEEE JSTQE 21(3) (2015)", url: "https://arxiv.org/abs/1408.2330" },
      { text: "Asynchronous MDI, 508.16 km of ultralow-loss fibre on spools: 42.64 bit/s, finite key", ref: "Zhou et al., PRL 130, 250801 (2023)", url: "https://arxiv.org/abs/2212.14190" },
    ],
  },
  {
    name: "Twin-field",
    trust: "An untrusted relay, single-photon interference and phase-coherent fields. The 2018 rate equation did not cover general attacks; later analyses do.",
    scaling: "About the square root of the transmittance. It is not point-to-point, so the repeaterless bound does not apply to it as it stands",
    results: [
      { text: "1002 km of ultralow-loss fibre on spools, 156.5 dB: 0.0034 bit/s, asymptotic", ref: "Liu et al., PRL 130, 210801 (2023)", url: "https://arxiv.org/abs/2303.15795" },
      { text: "The same fibre: 0.0011 bit/s, finite and composable", ref: "Quantum Front. 2, 16", url: "https://arxiv.org/abs/2402.00005" },
      { text: "253.9 km of deployed fibre, Frankfurt to Kehl, 56.0 dB: 110.1 bit/s over 7.5 h, finite key", ref: "Pittaluga et al., Nature 640, 911 (2025)", url: "https://doi.org/10.1038/s41586-025-08801-w" },
    ],
  },
  {
    name: "Device-independent",
    trust: "The key rate comes from a Bell (CHSH) violation. Quantum theory, isolation of the labs, private inputs and trusted classical processing are still assumed.",
    scaling: "Not modelled on this page",
    results: [
      { text: "Trapped ions about 2 m apart, in one room: 95,884 bits extracted, finite key at 1e-10, general attacks", ref: "Nadlinger et al., Nature 607, 682 (2022)", url: "https://arxiv.org/abs/2109.14600" },
      { text: "Atoms 400 m apart, 700 m of fibre: 0.07 bit per event, asymptotic", ref: "Zhang et al., Nature 607, 687 (2022)", url: "https://arxiv.org/abs/2110.00575" },
      { text: "11 km on spools, all nodes in one lab, locality loophole open: an estimated 0.112 bit per event, finite key at 1e-5; 100 km is asymptotic only", ref: "Science 391, 592 (2026)", url: "https://arxiv.org/abs/2602.09596" },
    ],
  },
];

const WP27 = "https://www.etsi.org/images/files/ETSIWhitePapers/etsi_wp27_qkd_imp_sec_FINAL.pdf";
/**
 * Where a guard can do something for MDI-QKD, each line with its sources, read at
 * the source on 2026-12-10. The relay's own misbehaviour is what the fake
 * announcements above model; the senders and the classical side are not modelled.
 */
const MONITORING: { where: string; text: string; refs: { ref: string; url: string }[] }[] = [
  {
    where: "At the relay, the protocol is the monitor.",
    text: "The users can detect any attempt to change how the relay works, since it shows up as a form of "
      + "ordinary eavesdropping. No special measures are needed to protect its detectors, and the focus "
      + "shifts to safeguarding the two transmitters",
    refs: [{ ref: "ETSI White Paper No. 27, 2018", url: WP27 }],
  },
  {
    where: "At each sender.",
    text: "Each transmitter is still trusted, and light sent into it is a way to attack it. Light injected into "
      + "a sender's laser diode raised the intensity of the states it prepared, in an experiment, and by the "
      + "authors' analysis this may compromise decoy-state BB84 and MDI-QKD; what a Trojan-horse probe can read "
      + "from the encoder is bounded in terms of the specification of passive optical components; and a passive "
      + "optical power limiter caps the power of the light coming in, with MDI-QKD against Trojan-horse attacks "
      + "among its proposed uses",
    refs: [
      { ref: "Huang et al., Phys. Rev. Applied 12, 064043 (2019), arXiv:1902.09792", url: "https://arxiv.org/abs/1902.09792" },
      { ref: "Lucamarini et al., Phys. Rev. X 5, 031030 (2015), arXiv:1506.01989", url: "https://arxiv.org/abs/1506.01989" },
      { ref: "Zhang et al., PRX Quantum 2, 030304 (2021), arXiv:2012.08702", url: "https://arxiv.org/abs/2012.08702" },
    ],
  },
  {
    where: "Where no monitor helps.",
    text: "Privacy amplification cannot prevent a denial of service, since cutting the channel always works; an "
      + "alternative channel to route the key, in a network for instance, prevents it. And the classical "
      + "channel must be authentic, which 2-universal hashing can achieve",
    refs: [{ ref: "ETSI White Paper No. 27, 2018", url: WP27 }],
  },
];

const drawOf = (seed: number | null): (() => number) => (seed === null ? Math.random : seededDraw(seed));

export default function QkdProtocols() {
  const narrow = useNarrowLayout();
  const reduced = usePrefersReducedMotion();
  const [protocol, setProtocol] = useState<RoundProtocol>("mdi");
  const [speedMs, setSpeedMs] = useState<number>(DEFAULT_ROUND_SPEED_MS);
  const [running, setRunning] = useState(false);
  const [round, setRound] = useState<Round | null>(null);
  const [rounds, setRounds] = useState<{ n: number; r: Round }[]>([]);
  const [partIndex, setPartIndex] = useState<number | null>(null);
  const [params, setParams] = useState<RateParams>({ ...PUBLISHED_RATE_PARAMS });
  const [relayShare, setRelayShare] = useState(0.5);
  const [fakeRate, setFakeRate] = useState("0");
  const pF = Number(fakeRate);
  const [signals, setSignals] = useState<string>(DEFAULT_FINITE_SIGNALS);
  // Null while they are being computed, so that no curve or export pairs them with other inputs than their own.
  const [finite, setFinite] = useState<DvFiniteCurves | null>(null);
  // The continuous-variable view's parameters live here, so the comparison draws what that view has set.
  const [cvParams, setCvParams] = useState<CvParams>({ ...CV_VIEW_DEFAULTS });
  const viewExports = useRef<ViewExports | null>(null);

  // The view is in the address, so it can be linked, and the page's other parameter (`seed`) stays beside it.
  const [query, setQuery] = useSearchParams();
  const view = viewFromQuery(query.get(VIEW_PARAM));
  const tabs = useRef<Partial<Record<QkdView, HTMLButtonElement | null>>>({});
  const pickView = (v: QkdView) => { if (v !== view) setQuery(queryForView(query, v)); };
  // The keys of a tab list: the arrows, Home and End choose a view and take focus to its tab.
  function onTabKey(e: KeyboardEvent<HTMLDivElement>) {
    const to = viewAfterKey(view, e.key);
    if (to === null) return;
    e.preventDefault();
    pickView(to);
    tabs.current[to]?.focus();
  }

  const seed = useMemo(() => seedFromLocation(), []);
  const draw = useRef(drawOf(seed));
  const counter = useRef(0);
  const photon0 = useRef<SVGGElement>(null);
  const photon1 = useRef<SVGGElement>(null);
  const frame = useRef(0);
  const nextRound = useRef(0);

  const hidePhotons = () => {
    placePhoton(photon0.current, undefined);
    placePhoton(photon1.current, undefined);
  };
  const stopPlay = () => {
    cancelAnimationFrame(frame.current);
    window.clearTimeout(nextRound.current);
    hidePhotons();
    setPartIndex(null);
  };
  const sendRound = () => {
    const r = playRound(protocol, draw.current);
    counter.current += 1;
    const n = counter.current;
    setRound(r);
    setRounds((old) => [{ n, r }, ...old].slice(0, ROUNDS_SHOWN));
  };

  // Each new round plays once. With reduced motion asked for no frame loop runs,
  // and the outcome shows at once.
  useEffect(() => {
    if (!round) return undefined;
    cancelAnimationFrame(frame.current);
    window.clearTimeout(nextRound.current);
    const finish = () => {
      hidePhotons();
      setPartIndex(null);
      if (running) nextRound.current = window.setTimeout(sendRound, reduced ? speedMs : speedMs * (1 - ROUND_PLAY_SHARE));
    };
    if (reduced) { finish(); return () => window.clearTimeout(nextRound.current); }
    const playMs = speedMs * ROUND_PLAY_SHARE;
    const started = performance.now();
    const refs = [photon0.current, photon1.current];
    const step = (t: number) => {
      const p = Math.min(1, (t - started) / playMs);
      if (p >= 1) { finish(); return; }
      setPartIndex(partAt(round.protocol, p));
      const at = photonsAt(round, p);
      refs.forEach((g, i) => placePhoton(g, at[i]));
      frame.current = requestAnimationFrame(step);
    };
    frame.current = requestAnimationFrame(step);
    return () => { cancelAnimationFrame(frame.current); window.clearTimeout(nextRound.current); };
    // A new round object restarts the play; the rest is read when it starts.
  }, [round, reduced]); // eslint-disable-line react-hooks/exhaustive-deps

  function run() { setRunning(true); sendRound(); }
  function pause() { setRunning(false); stopPlay(); }
  function step() { setRunning(false); sendRound(); }
  function reset() {
    setRunning(false);
    stopPlay();
    setRound(null);
    setRounds([]);
    counter.current = 0;
    draw.current = drawOf(seed);
  }
  function pickProtocol(p: RoundProtocol) {
    reset();
    setProtocol(p);
  }
  // Leaving the discrete-variable view stops its round: nothing it started runs on behind another view.
  useEffect(() => {
    if (view === "dv") return;
    setRunning(false);
    stopPlay();
  }, [view]); // eslint-disable-line react-hooks/exhaustive-deps

  const lengths = useMemo(() => dvLengths(), []);
  // Only MDI-QKD has a relay that announces results, so only its curve takes p_f (lib/sim/qkdFamilies.ts).
  const curves = useMemo(() => dvCurves(lengths, params, relayShare, pF), [lengths, params, relayShare, pF]);
  const reach = useMemo(() => dvReach(params, relayShare, pF), [params, relayShare, pF]);
  const shownReach = Object.fromEntries(Object.entries(reach).map(([name, km]) => [name, reachText(km)]));
  const honestMdiReach = useMemo(() => maxDistanceKm("mdi", params, relayShare), [params, relayShare]);

  useEffect(() => {
    setFinite(null);
    if (view !== "dv") return undefined;
    const found: DvFiniteCurves = { bb84: [], bbm92: [], mdi: [] };
    const rates = dvFiniteRates(lengths, params, relayShare, pF, Number(signals));
    let timer = 0;
    const slice = () => {
      const until = performance.now() + FINITE_SLICE_MS;
      do {
        const next = rates.next();
        if (next.done) { setFinite(found); return; }
        const [name, rate] = next.value;
        found[name].push(rate);
      } while (performance.now() < until);
      timer = window.setTimeout(slice);
    };
    timer = window.setTimeout(slice);
    return () => window.clearTimeout(timer);
  }, [view, lengths, params, relayShare, pF, signals]);
  /** The last length of the chart's grid with key; past it there is none. */
  const finiteEnd = (name: RateProtocol, rates: DvFiniteCurves) => {
    const withKey = rates[name].filter((r) => r > 0).length;
    return withKey === 0 ? "none" : `${lengths[withKey - 1]} km`;
  };

  function csvRows() {
    return lengths.map((l, i) => ({
      length_km: l,
      plob_bound_bits_per_use: l === 0 ? "" : plobBound(fibreTransmittance(params.alphaDbPerKm, l)),
      ...Object.fromEntries(RATE_PROTOCOLS.flatMap((name) => [
        [`${name}_rate_bits_per_pulse`, curves[name][i].rate],
        [`${name}_intensity`, curves[name][i].intensity ?? ""],
        [`${name}_finite_rate_bits_per_signal`, finite?.[name][i] ?? ""],
      ])),
      finite_signals_sent: Number(signals),
      finite_rates: finite ? "computed" : "still being computed",
      relay_share: relayShare,
      mdi_fake_announcements_per_pulse_pair: pF,
      ...params,
    }));
  }
  function runLog(): string {
    const head = [
      "# QKD Protocols: idealised rounds and key rates (model; nothing here is measured)",
      `# generated: ${new Date().toISOString()}`,
      `# protocol:  ${PROTOCOL_NAMES[protocol]}`,
      `# seed:      ${seed === null ? "unpinned" : seed}`,
      `# rates at:  ${JSON.stringify(params)}, relay share ${relayShare}`,
      `# MDI relay's fake announcements per pulse pair (this page's model): ${pF}`,
      `# longest fibre with key in this model, asymptotic, km: ${JSON.stringify(shownReach)}`,
      `# finite-key curves: ${signals} signals sent`,
      "",
    ];
    const body = [...rounds].reverse().map(({ n, r }) =>
      `round ${n}: Alice ${r.alice.basis}${r.alice.bit} Bob ${r.bob.basis}${r.bob.bit}${r.relay ? ` relay ${r.relay}` : ""} `
      + `${r.kept ? `kept, bit ${r.key}` : "discarded"} (${r.why})`);
    return [...head, ...body, ""].join("\n");
  }

  const parts = ROUND_PARTS[protocol];
  const head = { ...cell, textAlign: "left" as const, color: colors.textPri };

  return (
    <div>
      <PageHeader
        title="QKD Protocols (DV and CV: idealised rounds and key rates)"
        subtitle={<>Discrete-variable (DV) protocols encode the key in properties of single-photon pulses and count
          photons; continuous-variable (CV) protocols encode it in quantities that take a continuous range of values,
          the quadratures of a light field, read with a coherent receiver. The DV view plays one round of BB84, BBM92
          or MDI-QKD at a time and draws the key-rate curves of the same three, asymptotic and for a finite number of
          signals; the CV view plays GG02 with a homodyne or a heterodyne receiver, at the asymptotic rate <Link to="/cv-qkd">/cv-qkd</Link>{" "}
          draws (that page also runs the link block by block, with a finite-size rate); the comparison puts both on
          the same axes. The link-by-link simulation is on{" "}
          <Link to="/protocol-lab">/protocol-lab</Link>, and the decoy-state BB84 rate on{" "}
          <Link to="/physics">/physics</Link> (asymptotic; the KMEs and /protocol-lab use the finite-key rate).
          {" "}<E2eStepLink route="/qkd-protocols" /></>}
      />

      <div role="note" style={{ border: `1px solid ${colors.warn}`, background: colors.panelDark,
                                 color: colors.textPri, borderRadius: 8, padding: "10px 12px",
                                 fontSize: 13, marginBottom: 12, lineHeight: 1.5 }}>
        <b>Model, not measurement.</b> Everything here is computed in your browser, in each of the three
        views. The rounds are idealised, with no loss, noise or eavesdropper; the continuous-variable
        round keeps the shot noise that a coherent state and its measurement always carry. The curves
        are the cited papers' formulas at the parameters shown, asymptotic except for the dotted ones of
        the DV view: not measured, not a bound for any real key, and not a prediction for any product. The running stack has no MDI-QKD or
        BBM92 backend, and no key from these models reaches it; its cvqkd backend computes a simpler
        form of the GG02 rate on its own. One input is this page's own addition, not a cited result: an
        MDI relay that fakes announcements, which can only lower the MDI curve.
      </div>

      <div style={{ marginBottom: 12 }}>
        <ExportToolbar
          name={EXPORT_NAME[view]}
          hasRunControl={view !== "compare"}
          animated={view !== "compare"}
          logProvider={() => (view === "dv" ? runLog() : viewExports.current?.log() ?? "")}
          pngTargetSelector={PNG_TARGET[view]}
          jsonProvider={() => (view === "dv"
            ? { model: "idealised rounds and the cited papers' rate formulas, computed in the browser: nothing is measured",
                params, relay_share: relayShare, mdi_fake_announcements_per_pulse_pair: pF, reach_km: shownReach,
                finite_key: { signals_sent: Number(signals), length_km: lengths, still_being_computed: finite === null, rate_bits_per_signal: finite },
                protocol, seed, rounds: rounds.map(({ n, r }) => ({ n, ...r })) }
            : viewExports.current?.json() ?? {})}
          csvProvider={() => (view === "dv" ? csvRows() : viewExports.current?.csv() ?? [])}
        />
      </div>

      {/* The switch between the three views: a tab list, each tab named by its text, the chosen one
          the only Tab stop and the arrows moving between them. Only the chosen view is drawn below it. */}
      <div role="tablist" aria-label="Protocol family" onKeyDown={onTabKey}
           style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 12 }}>
        {QKD_VIEWS.map((v) => {
          const chosen = v === view;
          return (
            <button key={v} type="button" role="tab" id={`qkd-tab-${v}`} ref={(el) => { tabs.current[v] = el; }}
                    aria-selected={chosen} aria-controls={chosen ? VIEW_PANEL_ID : undefined} tabIndex={chosen ? 0 : -1}
                    onClick={() => pickView(v)}
                    style={{ padding: "8px 14px", fontSize: 13, fontWeight: 600, borderRadius: 6, cursor: "pointer",
                             color: chosen ? "#fff" : colors.textSec,
                             background: chosen ? colors.active : "transparent",
                             border: `1px solid ${chosen ? colors.accent : colors.borderLt}` }}>
              {VIEW_TABS[v]}
            </button>
          );
        })}
      </div>

      <div role="tabpanel" id={VIEW_PANEL_ID} aria-labelledby={`qkd-tab-${view}`}>
      {view === "cv" && <QkdCvView params={cvParams} setParams={setCvParams} seed={seed} exports={viewExports} />}
      {view === "compare" && (
        <QkdCompareView dvParams={params} setDvParams={setParams} relayShare={relayShare} fakeRate={fakeRate}
                        cvParams={cvParams} exports={viewExports} />
      )}
      {view === "dv" && (<>
      <Panel title="One round at a time" style={{ marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: colors.textSec }}>Protocol{" "}
            <select aria-label="Protocol" value={protocol} onChange={(e) => pickProtocol(e.target.value as RoundProtocol)}>
              {(Object.keys(PROTOCOL_NAMES) as RoundProtocol[]).map((p) => <option key={p} value={p}>{PROTOCOL_NAMES[p]}</option>)}
            </select>
          </label>
          <Button onClick={run} disabled={running}>▶ Run</Button>
          <Button variant="secondary" onClick={pause} disabled={!running}>⏸ Pause</Button>
          <Button variant="secondary" onClick={step} disabled={running}>⏭ Step</Button>
          <Button variant="ghost" onClick={reset}>⏹ Reset</Button>
          <label style={{ fontSize: 12, color: colors.textSec }}>Speed{" "}
            <select aria-label="Round speed" value={speedMs} onChange={(e) => setSpeedMs(Number(e.target.value))}>
              {ROUND_SPEEDS.map((s) => <option key={s.id} value={s.ms}>{s.label}</option>)}
            </select>
          </label>
        </div>
        <ScrollRegion aria-label="The round, drawn">
          <div style={{ maxWidth: 900, minWidth: FIGURE_MIN_PX, margin: "0 auto" }}>
            <QkdRoundSvg protocol={protocol} round={round} partIndex={partIndex}
                         photonRefs={[photon0, photon1]} compact={narrow} />
          </div>
        </ScrollRegion>
        <p style={{ fontSize: 12, color: colors.textSec, lineHeight: 1.6, margin: "6px 0 0" }}>
          The optics are those of {OPTICS[protocol].source}, redrawn. {OPTICS_NOTE[protocol]}
        </p>
        <ol style={{ listStyle: "none", margin: "8px 0 0 0", padding: 0, display: "grid", gap: 6,
                     gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))" }}>
          {parts.map((label, i) => {
            const lit = partIndex === i;
            const reached = round !== null && (partIndex === null || i <= partIndex);
            return (
              <li key={label} aria-current={lit ? "step" : undefined}
                  style={{ fontSize: 11, padding: "4px 6px", borderRadius: 4, minWidth: 0,
                           ...PART_EDGES(lit ? colors.accent : colors.border),
                           borderLeft: `4px solid ${reached ? colors.success : colors.border}`,
                           background: lit ? colors.active : "transparent",
                           color: reached ? colors.textPri : colors.textMute,
                           transition: "background 0.12s, border-color 0.12s" }}>
                {i + 1}. {label}
              </li>
            );
          })}
        </ol>
        {protocol === "mdi" && (
          <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.5 }}>
            With linear optics the relay can identify only two of the four Bell states, so it reports
            <b> ψ−</b>, <b>ψ+</b> or no result. Equal bits in the Z basis bunch and give no result; in the
            X basis a pair gives a result half of the time. Bob flips his bit in the Z basis, and in the
            X basis only on ψ− (Lo, Curty and Qi, 2012, Table I). The relay learns the relation between
            the two bits and neither bit.
          </div>
        )}
        <ScrollRegion aria-label="Latest rounds table" style={{ marginTop: 8 }}>
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_ROUNDS_TABLE_MIN_PX : undefined }}>
            <thead>
              <tr>
                {["Round", "Alice", "Bob", ...(protocol === "mdi" ? ["Relay", "Bob flips"] : []), "Outcome"].map((h) =>
                  <th key={h} style={head}>{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {rounds.length === 0 ? (
                <tr><td style={cell} colSpan={protocol === "mdi" ? 6 : 4}>Press Run or Step to send a round.</td></tr>
              ) : rounds.map(({ n, r }) => (
                <tr key={n}>
                  <td style={cell}>{n}</td>
                  <td style={cell}>{r.alice.basis}, {r.alice.bit} = {stateLabel(r.alice.basis, r.alice.bit)}</td>
                  <td style={cell}>{r.bob.basis}, {r.bob.bit} = {stateLabel(r.bob.basis, r.bob.bit)}</td>
                  {protocol === "mdi" && <td style={cell}>{r.relay === "none" ? "no result" : r.relay === "psi-" ? "ψ−" : "ψ+"}</td>}
                  {protocol === "mdi" && <td style={cell}>{r.kept ? (r.flip ? "yes" : "no") : "n/a"}</td>}
                  <td style={{ ...cell, color: r.kept ? colors.success : colors.textMute }}>
                    {r.kept ? `kept, bit ${r.key}` : "discarded"}: {r.why}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      </Panel>

      <Panel title="Key rate against fibre length (model)" style={{ marginBottom: 12 }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 8, marginBottom: 8 }}>
          {FIELDS.map((f) => (
            <label key={f.key} style={{ fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column", gap: 2 }}>
              {f.label}
              <input aria-label={f.label} type="number" min={f.min} max={f.max} step={f.step} value={params[f.key]}
                     onChange={(e) => {
                       const v = Number(e.target.value);
                       if (e.target.value !== "" && v >= f.min && v <= f.max) setParams({ ...params, [f.key]: v });
                     }} />
            </label>
          ))}
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column", gap: 2 }}>
            Relay or source position, share of the fibre on Alice's side: {relayShare.toFixed(2)}
            <input aria-label="Relay or source position" type="range" min={0.1} max={0.9} step={0.05} value={relayShare}
                   onChange={(e) => setRelayShare(Number(e.target.value))} />
          </label>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
            {FAKE_RATE_LABEL}
            <select aria-label={FAKE_RATE_LABEL} value={fakeRate} onChange={(e) => setFakeRate(e.target.value)}
                    style={{ maxWidth: "100%", minWidth: 0 }}>
              {FAKE_RATES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
            </select>
          </label>
          <label style={{ fontSize: 12, color: colors.textSec, display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
            {SIGNALS_LABEL}
            <select aria-label={SIGNALS_LABEL} value={signals} onChange={(e) => setSignals(e.target.value)}
                    style={{ maxWidth: "100%", minWidth: 0 }}>
              {FINITE_SIGNALS.map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
        </div>
        <div style={{ marginBottom: 8 }}>
          <Button variant="ghost" size="sm" onClick={() => { setParams({ ...PUBLISHED_RATE_PARAMS }); setRelayShare(0.5); setFakeRate("0"); setSignals(DEFAULT_FINITE_SIGNALS); }}>
            Back to the published parameters
          </Button>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: narrowColumns(narrow, "repeat(3, minmax(0, 1fr))"), gap: 12, marginBottom: 8 }}>
          {RATE_PROTOCOLS.map((name) => (
            <KPI key={name} value={reachText(reach[name])}
                 label={`${DV_CURVE_NAMES[name]}${name === "mdi" && pF > 0 ? `, relay faking p_f = ${fakeRate}` : ""}: longest fibre with key, asymptotic, this model (km)`} />
          ))}
        </div>
        {pF > 0 && (
          <div style={{ fontSize: 12, color: colors.textSec, marginBottom: 8 }}>
            With an honest relay the same MDI-QKD curve reaches {reachText(honestMdiReach)} km.
          </div>
        )}
        <Plot
          data={[
            ...RATE_PROTOCOLS.map((name) => ({
              x: lengths, y: curves[name].map((c) => (c.rate > 0 ? c.rate : null)),
              type: "scatter" as const, mode: "lines+markers" as const, marker: curveMarks(DV_CURVE_SYMBOLS[name]),
              name: name === "mdi" && pF > 0 ? `${DV_CURVE_NAMES.mdi}, p_f = ${fakeRate}` : DV_CURVE_NAMES[name],
              line: { color: DV_CURVE_COLOURS[name], width: 2 },
              hovertemplate: "%{x} km: %{y:.3e} bits per pulse<extra>%{fullData.name}</extra>",
            })),
            ...(finite ? RATE_PROTOCOLS : []).map((name) => ({
              x: lengths, y: finite![name].map((rate) => (rate > 0 ? rate : null)),
              type: "scatter" as const, mode: "lines+markers" as const, marker: curveMarks(DV_CURVE_SYMBOLS[name]), showlegend: false,
              name: `${DV_CURVE_NAMES[name]}, ${signals} signals`,
              line: { color: DV_CURVE_COLOURS[name], width: 2, dash: "dot" as const },
              hovertemplate: "%{x} km: %{y:.3e} bits per signal<extra>%{fullData.name}</extra>",
            })),
            {
              x: lengths.slice(1), y: lengths.slice(1).map((l) => plobBound(fibreTransmittance(params.alphaDbPerKm, l))),
              type: "scatter" as const, mode: "lines" as const, name: "Repeaterless bound, fibre only",
              line: { color: colors.textMute, width: 2, dash: "dash" as const },
              hovertemplate: "%{x} km: %{y:.3e} bits per channel use<extra>%{fullData.name}</extra>",
            },
          ]}
          layout={{
            autosize: true, height: narrow ? 320 : 420, margin: { l: 70, r: 20, t: 16, b: 50 },
            paper_bgcolor: "rgba(0,0,0,0)", plot_bgcolor: "rgba(0,0,0,0)", font: { color: colors.textSec, size: 12 },
            xaxis: { title: { text: "Fibre length (km)" }, gridcolor: colors.border, range: [0, DV_CURVE_MAX_KM] },
            yaxis: { title: { text: "Secret-key rate (bits per pulse)" }, type: "log", gridcolor: colors.border, range: [-10, 1], exponentformat: "e" },
            legend: { orientation: "h", y: narrow ? -0.45 : -0.2 },
          }}
          config={PLOT_CONFIG}
          style={{ width: "100%" }}
          useResizeHandler
        />
        <div style={{ fontSize: 12, color: colors.textSec, marginTop: 8, lineHeight: 1.6 }}>
          <div><b>Dotted: the same three for {signals} signals sent</b>, which are pulses for BB84, pulses of the pair
            source for BBM92 and pairs of pulses for MDI-QKD; at 1 GHz, 1e12 take 17 minutes.
            {finite && ` The longest length with key on this chart's ${DV_CURVE_STEP_KM} km grid: ${RATE_PROTOCOLS.map((name) => `${DV_CURVE_NAMES[name]}, ${finiteEnd(name, finite)}`).join("; ")}.`}</div>
          <div>They take the expected counts, two decoy states where there are decoys, and a failure probability of
            1e-10. BB84's and BBM92's proofs cover general attacks; BBM92's takes Alice's measurements as ideal ones on a
            qubit, and whether it holds for this source, which at times emits several pairs, was not checked. MDI-QKD's
            curve moves each count by 6.47 standard deviations, as if the counts were Gaussian, so it is an estimate and
            not a security bound. With more background or misalignment than at the start, BB84&apos;s dotted line can pass its
            solid one where the key ends: its formula also counts events without a photon from Alice as key, and the solid
            line&apos;s does not.</div>
          <div><b>Read the solid lines together.</b> All three are asymptotic, with infinitely many decoy states where
            there are decoys and the basis factor at 1, the limit of very biased bases. With balanced bases
            the BB84 and BBM92 curves halve, and the MDI curve quarters if only the Z basis gives key.</div>
          <div>The intensity is chosen afresh at each length. BBM92's source and MDI's relay sit at the
            position set above; MDI's second intensity is set so that both pulses arrive equally bright,
            which minimises the intrinsic error but is not a joint optimum when the arms differ.</div>
          <div>The dashed bound (Pirandola et al., 2017) is per channel use over the fibre alone, without the
            detectors, so it sits above all of these. A longer reach on this chart is a statement about
            these formulas at these parameters, not a ranking of protocols or of any product.</div>
          <div><b>A relay that fakes announcements</b> is this page's own model, not a cited result. MDI-QKD
            does not trust its relay, so the control above lets it announce a result on a share p_f of the
            pulse pairs when none happened. The two bits of a fake agree half the time, so the decoy
            estimates count it as background with a 50 % error: the single-photon yield and the gain both
            rise by p_f, and their error rates move toward 50 %.</div>
          <div>Why the key can only shrink as p_f grows: a fake is a coin toss with no secret in it, yet error
            correction must still pay for it, at least f bits per fake. Mixing coin tosses into the honest
            events also pulls their error rate toward 50 %, and because the binary entropy curves downward,
            the mixture keeps no more secret bits than the honest events alone. So at any intensity the rate
            falls by at least f × p_f, and so does its best value; the reach above shortens with it
            (docs/keyrate.md, section 9.6).</div>
          <div style={{ color: colors.textMute }}>
            Sources: Lo, Curty and Qi, PRL 108, 130503 (2012), for the parameters and the MDI formula; Ma and
            Razavi, PRA 86, 062319 (2012), for its closed forms; Ma, Fung and Lo, PRA 76, 012307 (2007), for
            BBM92; Lo, Ma and Chen, PRL 94, 230504 (2005), for BB84; Pirandola et al., Nat. Commun. 8, 15043
            (2017), for the bound. For the dotted curves: Lim et al., PRA 89, 022307 (2014), for BB84; Lim, Xu, Pan and
            Ekert, PRL 126, 100501 (2021), for BBM92; Xu, Xu and Lo, PRA 89, 052333 (2014), for MDI-QKD. Derivation and
            checks: docs/keyrate.md, section 9.
          </div>
        </div>
        <section aria-label="Where monitoring belongs"
                 style={{ fontSize: 12, color: colors.textSec, marginTop: 10, lineHeight: 1.6,
                          border: `1px solid ${colors.border}`, borderRadius: 6, padding: "8px 10px" }}>
          <b style={{ color: colors.textPri }}>Where monitoring belongs</b>
          <ul style={{ margin: "4px 0 0 0", paddingLeft: 16 }}>
            {MONITORING.map((m) => (
              <li key={m.where}><b>{m.where}</b> {m.text}{" "}
                {m.refs.map((r, i) => (
                  <span key={r.url}>{i === 0 ? "(" : "; "}<a href={r.url} target="_blank" rel="noreferrer"
                    style={{ color: colors.accent }}>{r.ref}</a>{i === m.refs.length - 1 ? ")." : ""}</span>
                ))}
              </li>
            ))}
          </ul>
        </section>
      </Panel>

      <TwinFieldPanel />
      <FieldExperimentsPanel />

      <Panel title="The discrete-variable families compared" style={{ marginBottom: 12 }}>
        <div style={{ fontSize: 12, color: colors.textSec, marginBottom: 8, lineHeight: 1.5 }}>
          Families whose key comes from discrete outcomes: a photon detected or not, one of two results. Twin-field
          QKD is among them, since its relay detects single photons, though the fields it sends are phase-coherent;
          so is device-independent QKD, whose key comes from the two-outcome measurements of a Bell test. GG02 and
          the other continuous-variable protocols are in the CV view.
        </div>
        <ScrollRegion aria-label="QKD families table">
          <table style={{ borderCollapse: "collapse", fontSize: 12, color: colors.textSec, width: "100%",
                          minWidth: narrow ? NARROW_FAMILIES_TABLE_MIN_PX : undefined }}>
            <thead>
              <tr>{["Family", "What it assumes", "Rate at high loss", "Selected results, with their conditions"].map((h) =>
                <th key={h} style={head}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {FAMILIES.map((f) => (
                <tr key={f.name}>
                  <td style={{ ...cell, color: colors.textPri }}>{f.name}</td>
                  <td style={cell}>{f.trust}</td>
                  <td style={cell}>{f.scaling}</td>
                  <td style={cell}>
                    <ul style={{ margin: 0, paddingLeft: 16 }}>
                      {f.results.map((r) => (
                        <li key={r.url}>{r.text} (<a href={r.url} target="_blank" rel="noreferrer" style={{ color: colors.accent }}>{r.ref}</a>)</li>
                      ))}
                    </ul>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
        <div style={{ fontSize: 11, color: colors.textMute, marginTop: 6 }}>
          Selected on 2026-11-05 from what could be read at the source, and not a ranking: distances, keys and
          fibres differ, and a spool in a lab is not a deployed link. Check the source before repeating a number.
        </div>
      </Panel>
      </>)}
      </div>
    </div>
  );
}
