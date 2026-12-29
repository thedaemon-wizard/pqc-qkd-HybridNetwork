import type { ReplayStep } from "../replay/replay";
import { framesShown } from "./bb84Run";
import type { Bb84Frame } from "./bb84Sim";
import { stateLabel, type Basis, type Bit, type Round } from "./qkdRounds";

/**
 * The clicks /bb84's photon table lists of a round, as rounds the optical figure of /qkd-protocols can play (roundOptics.ts): what Alice
 * sent, the basis Bob measured in and the detector that clicked, as the engine reports them. The engine does not say why a click is
 * wrong, so neither does this.
 */
const BASIS: readonly Basis[] = ["Z", "X"]; // 0 is + in the table, 1 is x

export function clickAsRound(f: Bb84Frame): Round {
  const wrong = f.basis_match && f.alice_bit !== f.bob_bit;
  return {
    protocol: "bb84", alice: { basis: BASIS[f.alice_basis], bit: f.alice_bit as Bit }, bob: { basis: BASIS[f.bob_basis], bit: f.bob_bit as Bit },
    relay: null, flip: false, clicks: [`SPD${f.bob_bit}`], kept: f.basis_match, key: null,
    why: !f.basis_match ? "Discarded: the bases differ." : wrong ? "Kept, and an error: the same basis, and the bits differ." : "Kept: the same basis, and the bits agree.",
  };
}

/** The click at a replay's cursor. Just after a new round the cursor is still the last round's, which may have had more clicks: then none. */
export function roundAt(frames: readonly Bb84Frame[], cursor: number): Round | null {
  const f: Bb84Frame | undefined = framesShown(frames)[cursor];
  return f ? clickAsRound(f) : null;
}

export const clickSteps = (frames: readonly Bb84Frame[]): ReplayStep[] => framesShown(frames).map((f) => {
  const r = clickAsRound(f);
  return { label: `pulse ${f.i}`, lights: [], check: { name: "the bits agree", ok: !f.basis_match || f.alice_bit === f.bob_bit },
    text: `Pulse ${f.i}: Alice sent ${stateLabel(r.alice.basis, r.alice.bit)} (${r.alice.basis} basis, ${r.alice.bit}), and Bob, in the ${r.bob.basis} basis, had a click in ${r.clicks[0]}, which is ${r.bob.bit}. ${r.why}` };
});
