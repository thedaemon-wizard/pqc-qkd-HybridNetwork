import type { ReplayStep } from "../replay/replay";
import { JAIN } from "./cvExperiment";

/** What Jain et al. (arXiv:2110.09262v2) report of the way from their symbols to a key: Table I, "Protocol operation" and the supplement's section 5. */
export const JAIN_KEY = {
  source: "Jain et al., arXiv:2110.09262, Fig. 1", states: 1e9, symbolsForReconciliation: 9.88e8, codeRate: 0.19, efficiency: 0.916, frameErrorRate: 0.0036, leakedBits: 1.6e9,
  symbolsForAmplification: 9.84e8, untrustedEfficiency: 0.35, untrustedExcess: 6.3e-3, keyBits: 53_452_436,
} as const;
/** Two syndromes a symbol, one for each quadrature, of 1 − R bits: the leak that the code's rate gives. */
export const leakFromRate = (): number => 2 * (1 - JAIN_KEY.codeRate) * JAIN_KEY.symbolsForReconciliation;
/** The symbols left when the frames that failed are taken out. */
export const symbolsLeft = (): number => (1 - JAIN_KEY.frameErrorRate) * JAIN_KEY.symbolsForReconciliation;

const key = JAIN_KEY.keyBits.toLocaleString("en-US");
export const CV_FLOW_LINES: Readonly<Record<string, string>> = {
  "Alice:State preparation": "10⁹ states of 1.45 photons", "Bob:State measurement": "9.88 × 10⁸ symbols kept", "Alice:Information reconciliation": "0.36 % of the frames fail",
  "Bob:Information reconciliation": "1.60 × 10⁹ bits leaked", "Alice:Parameter estimation": "excess noise 6.3 × 10⁻³", "Alice:Privacy amplification": `${key} bits`, "Bob:Privacy amplification": `${key} bits`,
};
const pair = (from: string, to: string) => `${from}>${to}`;
/** The steps of the published chart, with the numbers the paper reports for each; nothing here is computed from their data. */
export function cvFlowSteps(): ReplayStep[] {
  const step = (label: string, text: string, ...lights: string[]): ReplayStep => ({ label, text, lights });
  const [ir, pe, pa] = ["Information reconciliation", "Parameter estimation", "Privacy amplification"];
  return [
    step("State preparation", `Alice's computer drives the modulator: 10⁹ coherent states, ${JAIN.symbolRate} million a second, of ${JAIN.mu} photons on average.`,
      "computer>transmitter", "Bias control and RF modulation>IQmod", "laser>IQmod", "IQmod>VATT", "Alice:State preparation"),
    step("Quantum channel", `They cross 20 km of fibre, which is taken to be in Eve's full control. Of 100 photons ${100 * JAIN.eta} arrive.`, "VATT>quantum channel", "quantum channel>PC", "Eve"),
    step("State measurement", "Bob mixes them with his own laser and reads both quadratures of each. After the synchronization 9.88 × 10⁸ symbols are left.",
      "PC>50/50 BS", "laser>50/50 BS", "50/50 BS>PD", "PD>minus", "computer>receiver", "Bob:State measurement"),
    step("Information reconciliation", "Alice's data are corrected to Bob's, not his to hers: he sends her a mapping, syndromes and hashes, and she decodes. With a code of rate 0.19 the syndromes are 1.60 × 10⁹ bits, all of them counted as known to Eve. The efficiency was 91.6 %.",
      pair("State preparation", ir), pair("State measurement", ir), "Bob:encode", "mapping, syndromes, hash", "Alice:decode"),
    step("Correctness check", "Alice compares the hashes and tells Bob which frames are right. 0.36 % of the frames failed.", "correctness check"),
    step("Parameter estimation", "Bob discloses the frames that failed. From them and the corrected ones Alice estimates the covariance matrix, and with it the channel's loss, its excess noise and what Eve can know.",
      pair(ir, pe), "erroneous frames", "Alice:estimate covariance matrix"),
    step("Privacy amplification", `Alice works out how long the key may be and sends the length with a seed. Both hash their 9.84 × 10⁸ symbols to ${key} bits.`,
      pair(pe, pa), "seed, secret key length", "Alice:apply random hash function", "Bob:apply hash function"),
    step("Key", `The two keys, s_A and s_B, go to the application: ${((1000 * JAIN_KEY.keyBits) / JAIN_KEY.states).toFixed(0)} bits from every 1,000 states, by division. The authors count each quadrature as a symbol and give 0.027 bits a symbol.`, pair(pa, "Application"), "Alice:s_A", "Bob:s_B"),
  ];
}
