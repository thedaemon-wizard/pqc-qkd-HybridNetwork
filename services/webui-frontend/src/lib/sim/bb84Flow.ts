import type { ReplayStep } from "../replay/replay";
import { pulsesInRound, type RoundRecord } from "./bb84Run";
import { BLOCK_BITS, CASCADE_PASSES, CHECK_BITS, TAG_KEY_BITS, TAGS } from "./bb84Distil";
import type { BlockReply } from "./bb84Distil.worker";
import { fmtCeiling, fmtCount, fmtNum, fmtPct, type Bb84Channel } from "./bb84RunView";
import { clickThresholds } from "./bb84Channel";

const SENT = "Device characterization, quantum state transmission and measurement", CLICKS = "Discard no clicks, randomly assign double clicks";
export interface Bb84Flow { steps: ReplayStep[]; /** The part at which the round stopped. */ bad: string[]; /** What stands under each part's name. */ lines: Record<string, string> }

/** The latest round and its block on the published flow chart (lib/figures/flowFigures.ts, BB84_FLOW): only what was run, up to where it stopped. */
export function bb84Flow(last: RoundRecord | null, reply: BlockReply | null, channel: Bb84Channel): Bb84Flow {
  const lines: Record<string, string> = { [`main:${CLICKS}`]: "this model has no double clicks", "main:Encryption": "not used: the parities count as leaked" };
  if (!last) return { steps: [], bad: [], lines };
  const steps: ReplayStep[] = [], bad: string[] = [], pulses = pulsesInRound(last.engine), { click } = clickThresholds(channel);
  const add = (label: string, text: string, ...lights: string[]) => steps.push({ label, text, lights });
  lines[`main:${SENT}`] = `${fmtCount(pulses)} pulses, μ = ${fmtNum(channel.mu)}, ${fmtNum(channel.linkLengthKm)} km`;
  add("Pulses", `Round ${fmtCount(last.n)}: ${fmtCount(pulses)} pulses over ${fmtNum(channel.linkLengthKm)} km, of which about ${fmtCount(click * pulses)} are expected to click.`, `main:${SENT}`);
  if (last.qber === null) {
    bad.push("Key sift"); lines["main:Key sift"] = "nothing was kept";
    add("Nothing sifted", "No click had matching bases, so there is no key to distil.", `${SENT}>Key sift`, `${CLICKS}>Key sift`, "Basis sift>Key sift");
    return { steps, bad, lines };
  }
  lines["main:Key sift"] = `QBER ${fmtPct(last.qber)}`; lines["main:Basis sift"] = "matching bases are kept";
  add("Sifting", `Pulses without a click are dropped, and of the clicks those with matching bases are kept. ${fmtPct(last.qber)} of the kept bits differ.`, `${SENT}>Key sift`, `${CLICKS}>Key sift`, "Basis sift>Key sift");
  if (last.outcome === "aborted") {
    bad.push("Abort"); lines["main:Abort"] = "before error correction";
    add("Abort", `The QBER is above the ceiling of ${fmtCeiling(channel.qberAbort)}. This page stops there, before error correction; the chart's way to Abort is a later one, when error correction or its verification fails.`, "main:Abort");
    return { steps, bad, lines };
  }
  if (!reply?.ok || reply.round !== last.n) return { steps, bad, lines };
  const b = reply.block;
  const bits = (n: number) => `${fmtCount(n)} bits`, tags = TAGS * TAG_KEY_BITS;
  lines["main:Error correction"] = `Cascade: ${fmtCount(b.errors)} wrong bits, ${fmtCount(b.parities)} parities`;
  add("Error correction", `The round's own bits stop here. A block of ${fmtCount(BLOCK_BITS)} random bits is made at its QBER, and Bob has ${fmtCount(b.errors)} of them wrong. Cascade compares ${fmtCount(b.parities)} parities in ${CASCADE_PASSES} passes and leaves ${fmtCount(b.errorsLeft)} wrong.`, "Key sift>Error correction");
  lines["main:Error verification"] = `${CHECK_BITS}-bit hashes ${b.verified ? "agree" : "differ"}`; lines["main:Authentication"] = `${TAGS} tags of the block's messages: ${bits(tags)}`;
  lines["main:Key pool"] = `this block: ${b.netBits < 0 ? "−" : "+"}${bits(Math.abs(b.netBits))}`;
  if (!b.verified) {
    bad.push("Abort"); add("Verification fails", `The two ${CHECK_BITS}-bit hashes differ, so the block is thrown away. The tags on its messages still cost ${bits(tags)}.`, "Error correction>Error verification", "Authentication>Error verification", "main:No", "Error verification>Abort");
    return { steps, bad, lines };
  }
  add("Error verification", `Each side hashes its block to ${CHECK_BITS} bits, and the two hashes agree.`, "Error correction>Error verification", "Authentication>Error verification");
  const amplify = ["main:Yes", "Error verification>Privacy amplification", "Authentication>Privacy amplification"];
  lines["main:Privacy amplification"] = b.finalBits ? `${fmtCount(BLOCK_BITS)} to ${bits(b.finalBits)}` : "nothing is left to keep";
  if (!b.finalBits) {
    bad.push("Privacy amplification"); add("Nothing left", `The parities, what Eve may know and the security terms use up the block, so no key is made of it. The tags still cost ${bits(tags)}.`, ...amplify);
    return { steps, bad, lines };
  }
  add("Privacy amplification", `A Toeplitz matrix, its seed sent by Alice, shortens both blocks to ${bits(b.finalBits)}${b.sameFinalBits ? ", the same at both ends" : ""}.`, ...amplify);
  add("Key pool", b.netBits < 0 ? `The tags on the messages use ${bits(tags)}, more than the ${fmtCount(b.finalBits)} kept: this block costs ${bits(-b.netBits)}.` : `The tags on the messages use ${TAGS} one-time keys of ${TAG_KEY_BITS} bits, so of ${bits(b.finalBits)} the block brings ${fmtCount(b.netBits)}.`, "Privacy amplification>Key pool", "Key pool>Authentication");
  return { steps, bad, lines };
}
