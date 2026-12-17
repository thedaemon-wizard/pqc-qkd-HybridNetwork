/**
 * What each /cv-qkd tab puts in the layered figure (components/QkdnLayersFigure.tsx), after ITU-T Y.3800 Fig. 3,
 * with the line names of ITU-T Y.3802. Tab A carries the run's block and the Key Lab's keys, and the key flow of the
 * SD-KMS testbed (N. Makris et al., arXiv:2611.15374v1, Fig. 1) on the block's clock; tab B both links; tab C, which
 * computes its paper's rate and makes no key, the quantum layer only, with the key management and service layers
 * dimmed. Pure functions: the figure and its text alternative are the same on every load.
 */
import type { LayersContent } from "../../components/QkdnLayersFigure";
import { NETWORK_DEFAULTS, keyFlow, type NetworkSettings } from "./classicalKeyAssignment";
import type { BlockResult, RunLink } from "./cvqkdRun";
import { fmtCount, fmtSnu } from "./cvqkdRunView";
import { SECONDS_PER_BLOCK, keyFlowAt, particleRates } from "./keyFlowClock";

const fmt = (v: number) => Math.round(v).toLocaleString("en-US");
/** Quantum symbols per second drawn on tabs B and C, which have no SD-KMS key flow: enough to see the direction. */
export const SYMBOLS_PER_SECOND = 6;

export function layersForTabA(a: { block: BlockResult | null; blocks: number; link: RunLink; keys: number; settings?: NetworkSettings }): LayersContent {
  const s = a.settings ?? NETWORK_DEFAULTS;
  const at = keyFlowAt(s, a.blocks * SECONDS_PER_BLOCK);
  const minutes = Math.round(at.seconds / 60);
  const b = a.block;
  const blockLine = b ? `block ${b.index + 1}: ${fmtCount(b.finalBits)} bits counted` : "no block yet";
  return {
    tab: "a",
    appsA: "IPsec encryptors, /tls, /e2e", appsB: `${fmt(at.consumed)} keys taken (SD-KMS)`,
    kmA: `Key Lab: ${a.keys} key(s)`, kmB: `agents hold ${fmt(at.store)} (SD-KMS)`,
    qkdA: ["QKD module: Alice", `Gaussian modulation, V_A ${fmtSnu(a.link.vA)}`],
    qkdB: ["QKD module: Bob", blockLine, `buffer ${fmt(at.buffer)} of ${fmt(s.bufferKeys)} (SD-KMS)`],
    quantum: [
      { id: "Qqc", kind: "quantum", arrow: "end", label: "Qqc: quantum channel, Alice to Bob" },
      { id: "Qsync", kind: "sync", arrow: "end", label: "Qsync: phase reference, Alice to Bob" },
      { id: "Qdist", kind: "sync", arrow: "start", label: "Qdist: estimation, reconciliation, Bob to Alice" },
    ],
    noKeys: false,
    rates: particleRates(s),
    label: "The QKD network's layers, after ITU-T Y.3800 Fig. 3, with ITU-T Y.3802's line names: the applications "
      + "and Ax in the service layer; a key manager at each node, Kx-1 between them and Ak up to the applications, "
      + "across the security boundary; a controller joined by Ck and Cq that handles no key; the QKD modules joined by "
      + "Qqc Alice to Bob, Qsync Alice to Bob and Qdist Bob to Alice, and Kq-1 up to the key managers. "
      + (b ? `Block ${b.index + 1}: ${fmtCount(b.finalBits)} bits counted, ${a.keys} key(s) in the Key Lab. ` : "No block yet. ")
      + `The key flow follows SD-KMS (Makris et al., Fig. 1) at ${minutes} minutes of a one-hour run: the buffer holds `
      + `${fmt(at.buffer)} of ${fmt(s.bufferKeys)} keys${keyFlow(s).bufferFills ? "" : " (it does not fill)"}, the agents `
      + `${fmt(at.store)}, and the encryptors have taken ${fmt(at.consumed)}.`,
  };
}

export function layersForTabB(b: { blockAB: BlockResult | null; blockBA: BlockResult | null }): LayersContent {
  const bits = (b.blockAB?.finalBits ?? 0) + (b.blockBA?.finalBits ?? 0);
  const any = b.blockAB || b.blockBA;
  return {
    tab: "b",
    appsA: "IPsec, TLS", appsB: "IPsec, TLS",
    kmA: any ? `${fmtCount(bits)} bits, both links` : "no block yet", kmB: "the same keys, by ID",
    qkdA: ["QKD modules: Alice", "sends on fibre 1", "receives on fibre 2"],
    qkdB: ["QKD modules: Bob", "receives on fibre 1", "sends on fibre 2"],
    quantum: [
      { id: "Qqc-1", kind: "quantum", arrow: "end", label: "Qqc, fibre 1: quantum channel, Alice to Bob" },
      { id: "Qqc-2", kind: "quantum", arrow: "start", label: "Qqc, fibre 2: quantum channel, Bob to Alice" },
      { id: "Qdist", kind: "sync", arrow: "both", label: "Qdist: each link's reconciliation, both ways" },
    ],
    noKeys: false,
    rates: { generate: SYMBOLS_PER_SECOND, fetch: 0, consume: 0 },
    label: "The QKD network's layers, after ITU-T Y.3800 Fig. 3, with ITU-T Y.3802's line names, for two links in "
      + "opposite directions: fibre 1's Qqc runs Alice to Bob and fibre 2's Bob to Alice; Qdist carries each link's "
      + "reconciliation; Kq-1 takes each link's bits up to the key managers, joined by Kx-1, and Ak hands keys to the "
      + `applications across the security boundary.${any ? ` This block: ${fmtCount(bits)} bits from both links.` : " No block yet."}`,
  };
}

export function layersForTabC(c: { TA: number; VB: number }): LayersContent {
  return {
    tab: "c",
    appsA: "no key to use", appsB: "no key to use",
    kmA: "tab C makes no key", kmB: "tab C makes no key",
    qkdA: ["QKD module: Alice", `beam splitter T_A ${c.TA}`, "homodyne on one output"],
    qkdB: ["QKD module: Bob", `coherent states, V_B ${c.VB}`, "heterodyne on the return"],
    quantum: [
      { id: "Qqc-f", kind: "quantum", arrow: "start", label: "Qqc, forward: Bob's state to Alice" },
      { id: "Qqc-r", kind: "quantum", arrow: "end", label: "Qqc, return: Alice's output back to Bob" },
      { id: "Qdist", kind: "sync", arrow: "both", label: "Qdist: reconciliation, both ways" },
    ],
    noKeys: true,
    rates: { generate: SYMBOLS_PER_SECOND, fetch: 0, consume: 0 },
    label: "The QKD network's layers, after ITU-T Y.3800 Fig. 3, with ITU-T Y.3802's line names, for the improved "
      + "two-way protocol: Qqc carries Bob's state to Alice and her output back to him on the same fibre, and Qdist "
      + "the reconciliation. This tab computes the paper's rate and makes no key, so its key management and service "
      + "layers are drawn dimmed.",
  };
}
