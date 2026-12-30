import type { ReplayStep } from "../replay/replay";
import { JAIN } from "./cvExperiment";

/** What Jain et al., Nat. Commun. 13, 4740 (2022), report of the way from their symbols to a key: "Protocol operation" and Supplementary Notes 2 and 5. */
export const JAIN_KEY = {
  source: "Jain et al., Nat. Commun. 13, 4740 (2022), Fig. 1", states: 1e9, symbolsForReconciliation: 9.88e8, codeRate: 0.19, codeLength: 512_000, punctured: 17_066, efficiency: 0.943,
  frameErrorRate: 0.121, symbolsForAmplification: 8.69e8, untrustedEfficiency: 0.36, untrustedExcess: 5.2e-3, keyBits: 41_378_264,
} as const;
/** The rate of the code once it is punctured: as much information in a shorter word. */
export const puncturedRate = (): number => (JAIN_KEY.codeRate * JAIN_KEY.codeLength) / (JAIN_KEY.codeLength - JAIN_KEY.punctured);
/** The reconciliation efficiency: a code's rate as a part of what a quadrature can carry at the signal-to-noise ratio they estimate. */
export const efficiencyFromRate = (rate: number): number => rate / (0.5 * Math.log2(1 + JAIN.reportedSnr));
/** The symbols left when the frames that failed are taken out. */
export const symbolsLeft = (): number => (1 - JAIN_KEY.frameErrorRate) * JAIN_KEY.symbolsForReconciliation;

const key = JAIN_KEY.keyBits.toLocaleString("en-US");
export const CV_FLOW_LINES: Readonly<Record<string, string>> = {
  "Alice:State preparation": "10⁹ states of 1.45 photons", "Bob:State measurement": "9.88 × 10⁸ symbols kept", "Alice:Information reconciliation": "12.1 % of the frames fail",
  "Bob:Information reconciliation": "a code of rate 0.197", "Alice:Parameter estimation": "excess noise 5.2 × 10⁻³", "Alice:Privacy amplification": `${key} bits`, "Bob:Privacy amplification": `${key} bits`,
};
/** The steps of the published chart, with the numbers the paper reports for each; nothing here is computed from their data. */
export function cvFlowSteps(): ReplayStep[] {
  const step = (label: string, text: string, ...lights: string[]): ReplayStep => ({ label, text, lights });
  const [ir, pe, pa, app] = ["Information reconciliation", "Parameter estimation", "Privacy amplification", "Secure data application"];
  return [
    step("State preparation", `Alice's modulator (MOD) writes pairs of random numbers on a laser's light: 10⁹ coherent states, ${JAIN.symbolRate} million a second, of ${JAIN.mu} photons on average.`, "Alice:State preparation"),
    step("Quantum channel", `They cross 20 km of fibre, which is taken to be in Eve's full control. Of 100 photons ${100 * JAIN.eta} arrive.`, "State preparation>State measurement", "Eve"),
    step("State measurement", "Bob mixes them with the light of his own laser (LO) and reads both quadratures of each (HD, heterodyne detection). After the synchronization 9.88 × 10⁸ symbols are left.", "Bob:State measurement"),
    step("Information reconciliation", "Alice's data are corrected to Bob's, not his to hers: he sends her a mapping, syndromes and hashes, and she decodes. Their code of rate 0.19, punctured to 0.197, reaches 94.3 % of what the channel allows.",
      `State preparation>${ir}`, `State measurement>${ir}`, "Bob:encode", "mapping, syndromes, hash", "Alice:decode"),
    step("Correctness check", "Alice compares the hashes and tells Bob which frames are right. 12.1 % of the frames failed. Without the puncturing it was 2.5 %, at an efficiency of 91.2 %.", "correctness check"),
    step("Parameter estimation", "Bob discloses the frames that failed and the calibration of his receiver. From them and the corrected frames Alice estimates the covariance matrix, and with it the channel's loss, its excess noise and what Eve can know.",
      `${ir}>${pe}`, "erroneous frames, calibration data", "Alice:estimate covariance matrix"),
    step("Privacy amplification", `Alice works out how long the key may be and sends the length with a seed. Both hash their 8.69 × 10⁸ symbols to ${key} bits.`,
      `${pe}>${pa}`, "seed, secret key length", "Alice:apply hash function", "Bob:apply hash function"),
    step("Key", `The two keys, s_A and s_B, are for the application: ${((1000 * JAIN_KEY.keyBits) / JAIN_KEY.states).toFixed(0)} bits from every 1,000 states, by division, in the worst case that their confidence intervals leave open.`, `${pa}>${app}`, "Alice:s_A", "Bob:s_B"),
    step("What the key is for", "Each side encrypts what it sends and decrypts what it gets, over a channel that Eve reads too. The figure shows this use; the experiment ends at the key.", "ciphertext A to B", "ciphertext B to A", "Alice:encrypt, decrypt", "Bob:encrypt, decrypt"),
  ];
}
