/**
 * What each /cv-qkd tab puts in the layered figure (components/QkdnLayersFigure.tsx), after ITU-T Y.3800 Fig. 3,
 * with the line names of ITU-T Y.3802. Tab A carries the run's block and the Key Lab's keys, and the key flow of the
 * SD-KMS testbed (N. Makris et al., arXiv:2611.15374v1, Fig. 1) on the block's clock; tab B both links; tab C, which
 * computes its paper's rate and makes no key, the quantum layer only, with the key management and service layers
 * dimmed. On the QKD link's classical channel, Qsync's phase reference goes with the symbols (tab A), and Qdist
 * carries the protocol's messages only in the part of a step that uses it: in each block of tabs A and B from parameter
 * estimation to the end of reconciliation, as the run figure lights them, and on tab C in its two classical stages;
 * what it carries is written under it in numbers the page computes for the run. Pure functions: the figure and its
 * text alternative are the same on every load.
 */
import type { LayersContent, QdistWindow } from "../../components/QkdnLayersFigure";
import { NETWORK_DEFAULTS, keyFlow, type NetworkSettings } from "./classicalKeyAssignment";
import type { BlockResult, RunLink } from "./cvqkdRun";
import { LIGHTS_AT, fmtCount, fmtShort, fmtSnu } from "./cvqkdRunView";
import { CLASSICAL_STAGE_IDS, TWO_WAY_STAGE_IDS, type TwoWayStageId } from "./cvqkdTwoWayStages";
import { SECONDS_PER_BLOCK, keyFlowAt, particleRates } from "./keyFlowClock";

const fmt = (v: number) => Math.round(v).toLocaleString("en-US");
/** Quantum symbols per second drawn on tabs B and C, which have no SD-KMS key flow: enough to see the direction. */
export const SYMBOLS_PER_SECOND = 6;

/**
 * Qdist in a block of tabs A and B: from parameter estimation, which discloses the block's symbols, to the end of
 * reconciliation, at the shares of the block's motion the run figure lights them (lib/sim/cvqkdRunView.ts,
 * LIGHTS_AT). A block whose worst case leaves no key stops at parameter estimation: no reconciliation follows.
 */
export function qdistInBlock(reconciled: boolean): QdistWindow {
  return { from: LIGHTS_AT.estimation, to: reconciled ? LIGHTS_AT.amplification : LIGHTS_AT.reconciliation };
}

/** Tab C's stage numbers that use the classical channel, from 1 (7 and 8: parameter estimation and the key rate). */
export const CLASSICAL_STAGE_NUMBERS: readonly number[] = CLASSICAL_STAGE_IDS.map((id) => TWO_WAY_STAGE_IDS.indexOf(id) + 1);

/** Qdist on tab C: the whole of a classical stage, and nothing in the other six. */
export function qdistAtStage(stage: TwoWayStageId | null): QdistWindow | null {
  return stage !== null && CLASSICAL_STAGE_IDS.includes(stage) ? { from: 0, to: Number.POSITIVE_INFINITY } : null;
}

export function layersForTabA(a: { block: BlockResult | null; blocks: number; link: RunLink; keys: number; settings?: NetworkSettings;
                                    /** The symbols a block discloses for parameter estimation (blockSplit), as the run figure says. */
                                    disclosed: number }): LayersContent {
  const s = a.settings ?? NETWORK_DEFAULTS;
  const at = keyFlowAt(s, a.blocks * SECONDS_PER_BLOCK);
  const minutes = Math.round(at.seconds / 60);
  const b = a.block;
  const blockLine = b ? `block ${b.index + 1}: ${fmtCount(b.finalBits)} bits counted` : "no block yet";
  const reconciled = !b || b.finalBits > 0;
  const qdistNote = [`${fmtShort(a.disclosed)} disclosed symbols a block,`,
    reconciled ? `then reconciliation (not run: β = ${a.link.beta})` : "no reconciliation: this block has no key"];
  return {
    tab: "a",
    appsA: "IPsec encryptors, /tls, /e2e", appsB: `${fmt(at.consumed)} keys taken (SD-KMS)`,
    kmA: `Key Lab: ${a.keys} key(s)`, kmB: `agents hold ${fmt(at.store)} (SD-KMS)`,
    qkdA: ["QKD module: Alice", `Gaussian modulation, V_A ${fmtSnu(a.link.vA)}`],
    qkdB: ["QKD module: Bob", blockLine, `buffer ${fmt(at.buffer)} of ${fmt(s.bufferKeys)} (SD-KMS)`],
    quantum: [
      { id: "Qqc", kind: "quantum", arrow: "end", label: "Qqc: quantum channel, Alice to Bob" },
      { id: "Qsync", kind: "sync", arrow: "end", label: "Qsync: phase reference, Alice to Bob", moves: "with-symbols" },
      { id: "Qdist", kind: "sync", arrow: "start", label: "Qdist: estimation, reconciliation, Bob to Alice", moves: "messages" },
    ],
    noKeys: false,
    rates: particleRates(s),
    qdist: qdistInBlock(reconciled),
    qdistNote,
    label: "The QKD network's layers, after ITU-T Y.3800 Fig. 3, with ITU-T Y.3802's line names: the applications "
      + "and Ax in the service layer; a key manager at each node, Kx-1 between them and Ak up to the applications, "
      + "across the security boundary; a controller joined by Ck and Cq that handles no key; the QKD modules joined by "
      + "Qqc Alice to Bob, Qsync Alice to Bob and Qdist Bob to Alice, and Kq-1 up to the key managers. "
      + (b ? `Block ${b.index + 1}: ${fmtCount(b.finalBits)} bits counted, ${a.keys} key(s) in the Key Lab. ` : "No block yet. ")
      + `The key flow follows SD-KMS (Makris et al., Fig. 1) at ${minutes} minutes of a one-hour run: the buffer holds `
      + `${fmt(at.buffer)} of ${fmt(s.bufferKeys)} keys${keyFlow(s).bufferFills ? "" : " (it does not fill)"}, the agents `
      + `${fmt(at.store)}, and the encryptors have taken ${fmt(at.consumed)}. `
      + `Qdist carries the block's ${fmtShort(a.disclosed)} disclosed symbols for parameter estimation, then `
      + (reconciled ? `the reconciliation (not run here: β = ${a.link.beta}, an input)` : "no reconciliation, as this block has no key")
      + "; Qsync's phase reference goes with the symbols.",
  };
}

export function layersForTabB(b: { blockAB: BlockResult | null; blockBA: BlockResult | null;
                                    /** The symbols a block discloses on each link (blockSplit: the two share the settings). */
                                    disclosed: number; beta: number }): LayersContent {
  const bits = (b.blockAB?.finalBits ?? 0) + (b.blockBA?.finalBits ?? 0);
  const any = b.blockAB || b.blockBA;
  const reconciled = !any || bits > 0;
  const qdistNote = [`each link: ${fmtShort(b.disclosed)} disclosed symbols a block,`,
    reconciled ? `then reconciliation (not run: β = ${b.beta})` : "no reconciliation: neither link has key"];
  return {
    tab: "b",
    appsA: "IPsec, TLS", appsB: "IPsec, TLS",
    kmA: any ? `${fmtCount(bits)} bits, both links` : "no block yet", kmB: "the same keys, by ID",
    qkdA: ["QKD modules: Alice", "sends on fibre 1", "receives on fibre 2"],
    qkdB: ["QKD modules: Bob", "receives on fibre 1", "sends on fibre 2"],
    quantum: [
      { id: "Qqc-1", kind: "quantum", arrow: "end", label: "Qqc, fibre 1: quantum channel, Alice to Bob" },
      { id: "Qqc-2", kind: "quantum", arrow: "start", label: "Qqc, fibre 2: quantum channel, Bob to Alice" },
      { id: "Qdist", kind: "sync", arrow: "both", label: "Qdist: each link's reconciliation, both ways", moves: "messages" },
    ],
    noKeys: false,
    rates: { generate: SYMBOLS_PER_SECOND, fetch: 0, consume: 0 },
    qdist: qdistInBlock(reconciled),
    qdistNote,
    label: "The QKD network's layers, after ITU-T Y.3800 Fig. 3, with ITU-T Y.3802's line names, for two links in "
      + "opposite directions: fibre 1's Qqc runs Alice to Bob and fibre 2's Bob to Alice; Qdist carries each link's "
      + "reconciliation; Kq-1 takes each link's bits up to the key managers, joined by Kx-1, and Ak hands keys to the "
      + `applications across the security boundary.${any ? ` This block: ${fmtCount(bits)} bits from both links.` : " No block yet."}`
      + ` Qdist carries each link's ${fmtShort(b.disclosed)} disclosed symbols a block for parameter estimation, then `
      + (reconciled ? `its reconciliation (not run here: β = ${b.beta}, an input).` : "no reconciliation, as neither link's block has key."),
  };
}

export function layersForTabC(c: { TA: number; VB: number; m: number; N: number; beta: number;
                                    /** The stage the stage run is at; null before the first. */
                                    stage: TwoWayStageId | null }): LayersContent {
  const [nPe, nRate] = CLASSICAL_STAGE_NUMBERS;
  const qdistNote = [`stage ${nPe}: ${fmtShort(c.m)} of ${fmtShort(c.N)} signals disclosed`,
    `stage ${nRate}: reconciliation at β_R = ${c.beta}`];
  return {
    tab: "c",
    appsA: "no key to use", appsB: "no key to use",
    kmA: "tab C makes no key", kmB: "tab C makes no key",
    qkdA: ["QKD module: Alice", `beam splitter T_A ${c.TA}`, "homodyne on one output"],
    qkdB: ["QKD module: Bob", `coherent states, V_B ${c.VB}`, "heterodyne on the return"],
    quantum: [
      { id: "Qqc-f", kind: "quantum", arrow: "start", label: "Qqc, forward: Bob's state to Alice" },
      { id: "Qqc-r", kind: "quantum", arrow: "end", label: "Qqc, return: Alice's output back to Bob" },
      { id: "Qdist", kind: "sync", arrow: "both", label: "Qdist: estimation, reconciliation, both ways", moves: "messages" },
    ],
    noKeys: true,
    rates: { generate: SYMBOLS_PER_SECOND, fetch: 0, consume: 0 },
    qdist: qdistAtStage(c.stage),
    qdistNote,
    label: "The QKD network's layers, after ITU-T Y.3800 Fig. 3, with ITU-T Y.3802's line names, for the improved "
      + "two-way protocol: Qqc carries Bob's state to Alice and her output back to him on the same fibre, and Qdist "
      + "the reconciliation. This tab computes the paper's rate and makes no key, so its key management and service "
      + `layers are drawn dimmed. Qdist carries messages only in stages ${nPe} and ${nRate}: in stage ${nPe} the `
      + `${fmtShort(c.m)} of ${fmtShort(c.N)} signals disclosed for parameter estimation, in stage ${nRate} the `
      + `reconciliation behind the key rate, at the efficiency β_R = ${c.beta}, an input (not run here).`,
  };
}
