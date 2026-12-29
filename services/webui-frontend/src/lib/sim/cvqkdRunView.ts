/**
 * What /cv-qkd's run says of itself: the seven stages of its figure with their lines, how
 * far a block got, why a block gave no key, the run's one-line readout and its log. Text
 * only, computed from the run's state, so the figure, the page and the exports say the
 * same thing and the tests can read it without a browser.
 */
import { KEY_BITS, PER_SYMBOL_MAX, SHOWN_SYMBOLS, blockSplit, linearModel, quadraturesPerSymbol, simulatedLink, type BlockResult,
         type RunLink, type RunSettings } from "./cvqkdRun";
import { CHECK_MARGIN, checkThreshold, receiverOf } from "./cvqkdReceiver";
import { phaseOf } from "./cvqkdPhase";
import type { RunState } from "./cvqkdRunner";

export type StageId = "alice" | "channel" | "bob" | "estimation" | "reconciliation" | "amplification" | "store";

/** The stages in the order a block passes them; the fourth is where a block without key stops. */
export const STAGES: readonly StageId[] = ["alice", "channel", "bob", "estimation", "reconciliation", "amplification", "store"];
export const STAGES_WITHOUT_KEY = 4;

/**
 * When each stage lights after a block arrives, as a share of the time the run figure takes over a block
 * (lib/runMotion.ts, motionSpanMs). The layered figure reads the same shares for when Qdist, the classical channel,
 * carries the block's messages: from parameter estimation to the end of reconciliation.
 */
export const LIGHTS_AT: Readonly<Record<StageId, number>> = Object.freeze({
  alice: 0, channel: 0.12, bob: 0.3, estimation: 0.42, reconciliation: 0.56, amplification: 0.7, store: 0.84,
});

/**
 * How many stages the latest block computed: none before a block, the four up to parameter
 * estimation for a block whose worst case leaves no key (Alice and Bob abort before
 * reconciliation), all seven for a block with key. The figure lights these and no others.
 */
export function stagesReached(last: Pick<BlockResult, "finalBits"> | null): number {
  if (!last) return 0;
  return last.finalBits > 0 ? STAGES.length : STAGES_WITHOUT_KEY;
}

/** A count as the figure writes it: whole with separators below a million, else two or three figures and a power of ten. */
export function fmtShort(n: number): string {
  if (!Number.isFinite(n)) return "too large to count";
  if (Math.abs(n) < 1e6) return Math.round(n).toLocaleString("en-US");
  const [mantissa, exponent] = n.toExponential(2).split("e");
  return `${mantissa.replace(/\.?0+$/, "")}e${Number(exponent)}`;
}

/** A count in full, as the table and the log write it. */
export const fmtCount = (n: number): string => (Number.isFinite(n) ? Math.round(n).toLocaleString("en-US") : "too large to count");

/** A transmittance: four decimals, or two figures and a power of ten below a thousandth. */
export function fmtT(t: number): string {
  if (!Number.isFinite(t)) return "not bounded";
  return Math.abs(t) > 0 && Math.abs(t) < 1e-3 ? t.toExponential(1) : t.toFixed(4);
}

/** An excess noise or another small number of shot-noise units: three figures. */
export function fmtSnu(x: number | null): string {
  if (x === null || !Number.isFinite(x)) return "not bounded";
  if (x === 0) return "0";
  return Math.abs(x) < 1e-3 ? x.toExponential(1) : x.toPrecision(3);
}

/** Bits per symbol: four decimals, or powers of ten below a thousandth. */
export function fmtBits(b: number | null): string {
  if (b === null || !Number.isFinite(b)) return "none";
  if (b === 0) return "0";
  return Math.abs(b) < 1e-3 ? b.toExponential(2) : b.toFixed(4);
}

const detectionLine = (link: RunLink) => (link.detection === "homodyne"
  ? "homodyne: one quadrature per symbol" : "heterodyne: both quadratures");

/** How a block's disclosed symbols are drawn at this size, as the page says it. */
export function drawPathText(s: RunSettings, link: RunLink): string {
  const split = blockSplit(s, link.detection);
  const modelled = Boolean(s.receiver?.on);
  const counted = modelled ? " The check's count of Bob's values outside its interval is drawn for the symbols not drawn one by one, "
    + "the kept ones included, from its own distribution." : "";
  if (split.disclosed <= PER_SYMBOL_MAX) {
    return `Each of the ${fmtCount(split.disclosed)} disclosed symbols of a block is drawn.${counted}`;
  }
  if (modelled) {
    return `The leading ${SHOWN_SYMBOLS} disclosed symbols of a block are drawn one by one, for the phase-space figure, and the `
      + `sums of the other ${fmtCount(split.disclosed - SHOWN_SYMBOLS)} are drawn at once from the normal distribution the `
      + "central limit theorem gives them, with the receiver model's closed-form means and covariance (five draws)." + counted;
  }
  return `The leading ${SHOWN_SYMBOLS} disclosed symbols of a block are drawn one by one, for the phase-space figure, and the `
    + `sums of the other ${fmtCount(split.disclosed - SHOWN_SYMBOLS)} are drawn at once from their exact distributions `
    + "(three draws), which is the same in distribution as drawing each.";
}

/** A value of the receiver model in square roots of shot-noise units, to the hundredth it is set to. */
export const fmtRoot = (x: number): string => (Number.isFinite(x) ? String(Math.round(x * 100) / 100) : "not bounded");

/** What the linear-range check found in a block, in a sentence. */
export function checkText(block: BlockResult): string {
  const c = block.check;
  if (!c.modelled || c.threshold === null) {
    return "The linear-range check: with the receiver model off, Bob's simulated receiver is linear over every value, so "
      + "there is no range to leave, and the check passes.";
  }
  const alpha = c.threshold + CHECK_MARGIN;
  const head = `The linear-range check (Qin, Kumar and Alléaume 2016, Sec. VIII b) reads all ${fmtCount(c.values)} of Bob's `
    + `values in block ${block.index + 1}: `;
  if (c.flagged) {
    const share = c.outside / c.values;
    return `${head}${fmtCount(c.outside)} of them (${share >= 0.001 ? `${(100 * share).toFixed(1)} %` : "a share under 0.1 %"}) `
      + `are outside ±${fmtRoot(c.threshold)} √SNU, inside his linear range of ±${fmtRoot(alpha)}, so his receiver did not `
      + "work linearly over the block, and Alice and Bob discard it before reconciliation: no key is counted.";
  }
  return `${head}none of them is outside ±${fmtRoot(c.threshold)} √SNU, inside his linear range of ±${fmtRoot(alpha)}, and `
    + "the block goes on.";
}

/** With the receiver model on: the latest block's estimates beside the channel as simulated, and what that means for its key. */
export function receiverComparison(block: BlockResult, link: RunLink) {
  const r = block.receiver;
  if (!r) return null;
  const e = block.estimates;
  const u = r.unchecked;
  const allowedBits = Math.floor(r.trueAllowed * block.split.symbols);
  const rows = [
    { what: "Transmittance T", estimate: `${fmtT(e.transmittance)} (at least ${fmtT(e.transmittanceMin)})`,
      simulated: fmtT(r.trueTransmittance) },
    { what: "Excess noise ξ (SNU at the channel input)", estimate: `${fmtSnu(e.xi)} (at most ${fmtSnu(e.xiMax)})`,
      simulated: fmtSnu(r.trueXi) },
    { what: "Key rate (bits per symbol)", estimate: u.rate > 0 ? fmtBits(u.rate) : "no key",
      simulated: r.trueAllowed > 0 ? `at most ${fmtBits(r.trueAllowed)}`
        : `none: β·I(A:B) − χ(B:E) = ${fmtBits(r.trueAsymptotic)} at the simulated values` },
    { what: "Bits this block", estimate: fmtCount(r.uncheckedBits), simulated: fmtCount(allowedBits) },
  ];
  const biased = `The estimate is biased: Bob's values pile up against his receiver's limit, so the spread they show is too `
    + `small, and the excess noise comes out at ${fmtSnu(e.xi)} SNU where the simulated channel has ${fmtSnu(r.trueXi)}.`;
  let sentence: string;
  if (u.rate > 0 && u.rate > r.trueAllowed) {
    sentence = `${biased} From it Alice and Bob would count ${fmtCount(r.uncheckedBits)} bits, where the channel allows `
      + `${r.trueAllowed > 0 ? `at most ${fmtCount(allowedBits)}` : "none"}: privacy amplification would leave bits an eavesdropper `
      + "can know, and the block's key would not be secret.";
  } else if (!(u.rate > 0)) {
    sentence = `${biased} This block would count no key from it in any case: ${u.reason === "slope"
      ? "its estimate does not bound the transmittance above zero" : "the worst case of its estimates leaves none"}.`;
  } else {
    sentence = `${biased} The key it would count is not above what the channel allows.`;
  }
  if (Math.abs(e.xi - r.trueXi) < 1e-3 * Math.max(1, r.trueXi)) {
    sentence = `The estimate is not biased here: Bob's values stay inside his linear range, and the excess noise comes out at `
      + `${fmtSnu(e.xi)} SNU, the simulated channel's ${fmtSnu(r.trueXi)}.`;
  }
  return { rows, sentence, linkXi: link.xi };
}

/** With the phase model on: the residual phase noise's terms and the excess noise it adds, beside the estimate. */
export function phaseComparison(block: BlockResult, link: RunLink) {
  const p = block.phase;
  if (!p) return null;
  const e = block.estimates;
  const rows = [
    { what: "Residual phase variance V_est (rad^2)", value: p.vEst.toExponential(2) },
    { what: "Excess noise it adds (SNU at the channel's input)", value: fmtSnu(p.xiPhase) },
    { what: "The channel's excess noise with it", value: fmtSnu(p.trueXi) },
    { what: "Alice and Bob estimate", value: `${fmtSnu(e.xi)} (at most ${fmtSnu(e.xiMax)})` },
  ];
  const sentence = `The residual phase noise adds ${fmtSnu(p.xiPhase)} SNU at the channel's input: V_est = `
    + `${p.vEst.toExponential(2)} rad^2, the drift's ${p.vDrift.toExponential(2)} over the interval between a reference `
    + `pulse and its signal, and the reference's estimation ${p.vError.toExponential(2)} after averaging. The channel then `
    + `carries ${fmtSnu(p.trueXi)} SNU, and the block's estimate comes out at ${fmtSnu(e.xi)} SNU.`;
  return { rows, sentence, linkXi: link.xi };
}

/** Why a block gave no key, in a sentence with its numbers. */
export function noKeyText(block: BlockResult, link: RunLink): string {
  const e = block.estimates;
  const r = block.rate;
  const m = fmtCount(block.split.disclosed);
  if (r.reason === "check") {
    const c = block.check;
    return `No key from this block: ${fmtCount(c.outside)} of Bob's ${fmtCount(c.values)} values are outside `
      + `±${fmtRoot(c.threshold ?? 0)} √SNU, the linear-range check's interval inside his receiver's range, so the receiver `
      + "did not work linearly over the block and its estimates cannot be trusted. Alice and Bob discard it before reconciliation.";
  }
  if (r.reason === "slope") {
    return `No key from this block: its ${m} disclosed symbols do not bound the transmittance above zero `
      + `(estimate ${fmtT(e.transmittance)}), so nothing bounds what an eavesdropper holds, and Alice and Bob stop `
      + "before reconciliation.";
  }
  return `No key from this block: its ${m} disclosed symbols bound the excess noise only below ${fmtSnu(e.xiMax)} SNU `
    + `(estimate ${fmtSnu(e.xi)}), and at the worst case in the confidence region the eavesdropper's share, `
    + `${fmtBits(r.chiWorst)} bits per symbol, with the finite-size term ${fmtBits(r.delta)}, is above the `
    + `${fmtBits(link.beta * r.iAb)} that reconciliation would keep. Alice and Bob stop before reconciliation.`;
}

export interface StageText {
  id: StageId;
  title: string;
  /** Up to three lines under the title. */
  lines: string[];
}

/**
 * The figure's seven boxes. A stage the latest block did not reach says so; before any
 * block each says what it will do.
 */
/** Who sends and who measures, and the sender's modulation variance's name: Alice to Bob unless a run says otherwise. */
export interface RunParties { sender: string; receiver: string; variance: string }
export const ALICE_TO_BOB: Readonly<RunParties> = Object.freeze({ sender: "Alice", receiver: "Bob", variance: "V_A" });
export const BOB_TO_ALICE: Readonly<RunParties> = Object.freeze({ sender: "Bob", receiver: "Alice", variance: "V_B" });

export function stageTexts(link: RunLink, s: RunSettings, lengthKm: number, raman: number, classicalChannels: number,
                           state: RunState, who: RunParties = ALICE_TO_BOB): StageText[] {
  const split = blockSplit(s, link.detection);
  const last = state.last;
  const reached = stagesReached(last);
  const notReached = last ? "not reached in this block" : "";
  const ramanLine = raman > 0
    ? `${fmtSnu(raman)} of it Raman, ${classicalChannels} classical channel${classicalChannels === 1 ? "" : "s"}`
    : "no Raman noise counted";
  const model = receiverOf(s.receiver);
  const estimation = last
    ? [last.check.modelled ? (last.check.flagged ? "the check discards the block" : "the check passes")
        : `${fmtShort(last.split.disclosed)} symbols disclosed`,
       `T ${fmtT(last.estimates.transmittance)}, at least ${fmtT(last.estimates.transmittanceMin)}`,
       `ξ ${fmtSnu(last.estimates.xi)}, at most ${fmtSnu(last.estimates.xiMax)}`]
    : [`${fmtShort(split.disclosed)} symbols disclosed`, "estimates T and ξ",
       model.on ? "checks the linear range" : "and their worst case"];
  const reconciliation = reached > 4 && last
    ? [`not run: β = ${link.beta}, an input`, `β·I(A:B) = ${fmtBits(link.beta * last.rate.iAb)} bits`]
    : [`not run: β = ${link.beta}, an input`, notReached];
  const amplification = reached > 5 && last
    ? ["not run: bits are counted", `${fmtBits(last.rate.rate)} bits per symbol`, `${fmtShort(last.finalBits)} bits, this block`]
    : ["not run: bits are counted", notReached];
  const store = [
    "a count: no key is held",
    `${fmtShort(state.storeBits)} bits so far`,
    `${fmtShort(state.keys)} keys of ${KEY_BITS} bits`,
  ];
  return [
    { id: "alice", title: who.sender, lines: [
      `Gaussian modulation, ${who.variance} = ${link.vA} SNU`,
      last ? `block ${last.index + 1}: ${fmtShort(last.split.symbols)} symbols` : `blocks of ${fmtShort(split.symbols)} symbols`,
    ] },
    { id: "channel", title: `Fibre, ${lengthKm} km`, lines: [
      `T = ${fmtT(link.transmittance)}`,
      `excess noise ${fmtSnu(simulatedLink(link, s).xi + (model.on ? model.addedNoise : 0))} SNU at its input`,
      model.on ? `${fmtSnu(model.addedNoise)} of it added by the model` : ramanLine,
    ] },
    { id: "bob", title: who.receiver, lines: [
      detectionLine(link),
      `η = ${link.eta}, v_el = ${link.vEl} SNU, trusted`,
      ...(model.on ? [`limit ±${fmtRoot(model.linearRange)}, offset ${fmtRoot(model.offset)} (a model)`] : []),
    ] },
    { id: "estimation", title: "Parameter estimation", lines: estimation },
    { id: "reconciliation", title: "Reconciliation", lines: reconciliation.filter(Boolean) },
    { id: "amplification", title: "Privacy amplification", lines: amplification.filter(Boolean) },
    { id: "store", title: "Key store", lines: store },
  ];
}

/** The run in one line: what the latest block gave, or what to press. */
export function runLine(state: RunState, link: RunLink): string {
  if (state.error) return `The run stopped: ${state.error}.`;
  const b = state.last;
  if (!b) return state.running ? "The run is on its opening block." : "No block yet: press Run or Step.";
  const head = `Block ${b.index + 1}: T estimated ${fmtT(b.estimates.transmittance)}, excess noise `
    + `${fmtSnu(b.estimates.xi)} SNU`;
  if (b.finalBits === 0) return `${head}. ${noKeyText(b, link)}`;
  return `${head}, at most ${fmtSnu(b.estimates.xiMax)}; ${fmtBits(b.rate.rate)} bits per symbol, `
    + `${fmtCount(b.finalBits)} bits from this block; the store counts ${fmtCount(state.storeBits)} bits, `
    + `${fmtCount(state.keys)} keys of ${KEY_BITS} bits.`;
}

/** The same in the few words the figure has room for. */
export function figureLine(state: RunState): string {
  const b = state.last;
  if (!b) return "No block yet: press Run or Step.";
  if (b.rate.reason === "slope") {
    return `Block ${b.index + 1}: no key. The disclosed symbols do not bound the transmittance above zero.`;
  }
  if (b.rate.reason === "check") {
    return `Block ${b.index + 1}: no key. ${fmtShort(b.check.outside)} of Bob's values are outside ±${fmtRoot(b.check.threshold ?? 0)}, `
      + "inside his receiver's limit: the linear-range check discards the block.";
  }
  if (b.finalBits === 0) {
    return `Block ${b.index + 1}: no key. The excess noise is only known to be below ${fmtSnu(b.estimates.xiMax)} SNU, `
      + "and at that worst case no key is left.";
  }
  return `Block ${b.index + 1}: ${fmtBits(b.rate.rate)} bits per symbol, ${fmtShort(b.finalBits)} bits; the store counts `
    + `${fmtShort(state.storeBits)} bits, ${fmtShort(state.keys)} keys of ${KEY_BITS} bits.`;
}

/** The run's log: what it was run with, and a line per block kept. */
export function runLogLines(state: RunState, link: RunLink, s: RunSettings, lengthKm: number, seed: number,
                            pinned: boolean, engine: string | null): string[] {
  const split = blockSplit(s, link.detection);
  const { slope, noiseVar } = linearModel(link);
  const head = [
    "# The run: blocks of Gaussian-modulated coherent states, drawn from a seeded generator (a simulation; nothing is measured)",
    `# seed: ${seed}${pinned ? " (pinned by ?seed=)" : " (drawn for this visit; add ?seed= to the address to run it again)"}`,
    `# link at ${lengthKm} km: ${JSON.stringify(link)}`,
    `# block: ${JSON.stringify(s)}; ${fmtCount(split.disclosed)} symbols disclosed, ${fmtCount(split.kept)} kept, `
      + `${quadraturesPerSymbol(link.detection)} value(s) per symbol`,
    `# the linear model y = t x + z: t = ${slope}, variance of z = ${noiseVar} SNU`,
    `# ${drawPathText(s, link)}`,
    `# computed in: ${engine ?? "nothing yet"}`,
    `# blocks: ${state.blocks}, with key: ${state.keyed}; store: ${fmtCount(state.storeBits)} bits, ${fmtCount(state.keys)} keys of ${KEY_BITS} bits (a count; no key is made)`,
  ];
  const model = receiverOf(s.receiver);
  const phase = phaseOf(s.phase);
  if (phase.on) {
    head.push(
      "# Bob's local oscillator generated locally, its phase tracked from reference pulses: a model of this page's "
        + "simulation, after Marie and Alleaume (2017); not a test of any device",
      `# combined linewidth ${phase.linewidthHz} Hz, symbol rate ${phase.symbolRateHz} Hz, a reference every `
        + `${phase.pilotInterval} symbols, ${phase.pilotPhotons} photons per reference, ${phase.pilotsAveraged} averaged; `
        + "the residual phase's excess noise is added at the channel's input",
    );
  }
  if (model.on) {
    head.push(
      "# Bob's receiver outside its linear range: a model of this page's simulated receiver, after Qin et al. (2018); not a test of any device",
      `# linear range +-${model.linearRange} sqrt(SNU), offset ${model.offset} sqrt(SNU), excess noise added ${model.addedNoise} SNU at the channel input; `
        + `the channel as simulated has excess noise ${link.xi + model.addedNoise} SNU`,
      `# the linear-range check (Qin, Kumar and Alleaume 2016, Sec. VIII b): a block with any of Bob's values outside +-${checkThreshold(model)} is discarded`,
    );
  }
  head.push("#", "# block\tT_est\tT_min\tT_max\txi_est\txi_max\tbeta_I\tchi_worst\tdelta\trate_bits_per_symbol\tfinal_bits\tno_key_because"
    + (model.on ? "\tcheck_values\tcheck_outside\tcheck_discarded\txi_simulated\trate_without_check\tbits_without_check" : "")
    + (phase.on ? "\tV_est_rad2\txi_phase_snu\txi_channel_with_phase_snu" : ""));
  const rows = state.history.map((r) => [
    r.n, r.transmittance, r.transmittanceMin, r.transmittanceMax, r.xi, r.xiMax ?? "not bounded", r.betaIAb,
    r.chiWorst ?? "not computed", r.delta, r.rate, r.finalBits,
    r.reason === null ? "" : r.reason === "slope" ? "transmittance not bounded above zero"
      : r.reason === "check" ? "discarded by the linear-range check" : "worst-case rate not positive",
    ...(model.on && r.check ? [r.check.values, r.check.outside, r.check.flagged ? "yes" : "no", r.check.trueXi ?? "",
                                r.check.uncheckedRate ?? "", r.check.uncheckedBits ?? ""] : []),
    ...(phase.on && r.phase ? [r.phase.vEst, r.phase.xiPhase, r.phase.trueXi] : []),
  ].join("\t"));
  return [...head, ...rows];
}
