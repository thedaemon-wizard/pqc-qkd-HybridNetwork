/**
 * What /cv-qkd's run says of itself: the seven stages of its figure with their lines, how
 * far a block got, why a block gave no key, the run's one-line readout and its log. Text
 * only, computed from the run's state, so the figure, the page and the exports say the
 * same thing and the tests can read it without a browser.
 */
import { KEY_BITS, PER_SYMBOL_MAX, SHOWN_SYMBOLS, blockSplit, linearModel, quadraturesPerSymbol, type BlockResult,
         type RunLink, type RunSettings } from "./cvqkdRun";
import type { RunState } from "./cvqkdRunner";

export type StageId = "alice" | "channel" | "bob" | "estimation" | "reconciliation" | "amplification" | "store";

/** The stages in the order a block passes them; the fourth is where a block without key stops. */
export const STAGES: readonly StageId[] = ["alice", "channel", "bob", "estimation", "reconciliation", "amplification", "store"];
export const STAGES_WITHOUT_KEY = 4;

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
  if (split.disclosed <= PER_SYMBOL_MAX) {
    return `Each of the ${fmtCount(split.disclosed)} disclosed symbols of a block is drawn.`;
  }
  return `The leading ${SHOWN_SYMBOLS} disclosed symbols of a block are drawn one by one, for the phase-space figure, and the `
    + `sums of the other ${fmtCount(split.disclosed - SHOWN_SYMBOLS)} are drawn at once from their exact distributions `
    + "(three draws), which is the same in distribution as drawing each.";
}

/** Why a block gave no key, in a sentence with its numbers. */
export function noKeyText(block: BlockResult, link: RunLink): string {
  const e = block.estimates;
  const r = block.rate;
  const m = fmtCount(block.split.disclosed);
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
export function stageTexts(link: RunLink, s: RunSettings, lengthKm: number, raman: number, classicalChannels: number,
                           state: RunState): StageText[] {
  const split = blockSplit(s, link.detection);
  const last = state.last;
  const reached = stagesReached(last);
  const notReached = last ? "not reached in this block" : "";
  const ramanLine = raman > 0
    ? `${fmtSnu(raman)} of it Raman, ${classicalChannels} classical channel${classicalChannels === 1 ? "" : "s"}`
    : "no Raman noise counted";
  const estimation = last
    ? [`${fmtShort(last.split.disclosed)} symbols disclosed`,
       `T ${fmtT(last.estimates.transmittance)}, at least ${fmtT(last.estimates.transmittanceMin)}`,
       `ξ ${fmtSnu(last.estimates.xi)}, at most ${fmtSnu(last.estimates.xiMax)}`]
    : [`${fmtShort(split.disclosed)} symbols disclosed`, "estimates T and ξ", "and their worst case"];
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
    { id: "alice", title: "Alice", lines: [
      `Gaussian modulation, V_A = ${link.vA} SNU`,
      last ? `block ${last.index + 1}: ${fmtShort(last.split.symbols)} symbols` : `blocks of ${fmtShort(split.symbols)} symbols`,
    ] },
    { id: "channel", title: `Fibre, ${lengthKm} km`, lines: [
      `T = ${fmtT(link.transmittance)}`,
      `excess noise ${fmtSnu(link.xi)} SNU at its input`,
      ramanLine,
    ] },
    { id: "bob", title: "Bob", lines: [
      detectionLine(link),
      `η = ${link.eta}, v_el = ${link.vEl} SNU, trusted`,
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
    "#",
    "# block\tT_est\tT_min\tT_max\txi_est\txi_max\tbeta_I\tchi_worst\tdelta\trate_bits_per_symbol\tfinal_bits\tno_key_because",
  ];
  const rows = state.history.map((r) => [
    r.n, r.transmittance, r.transmittanceMin, r.transmittanceMax, r.xi, r.xiMax ?? "not bounded", r.betaIAb,
    r.chiWorst ?? "not computed", r.delta, r.rate, r.finalBits,
    r.reason === null ? "" : r.reason === "slope" ? "transmittance not bounded above zero" : "worst-case rate not positive",
  ].join("\t"));
  return [...head, ...rows];
}
