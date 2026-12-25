import type { CSSProperties } from "react";
import { colors } from "../lib/commonStyles";
import { BLOCK_BITS, CASCADE_PASSES, CHECK_BITS, TAG_KEY_BITS, TAGS, type DistilledBlock } from "../lib/sim/bb84Distil";
import { fmtCount } from "../lib/sim/bb84RunView";

/** The table's rows: what was done to the block, and what came of it. */
const ROWS: [what: string, of: (b: DistilledBlock) => string][] = [
  ["Bits Bob has wrong, before and after Cascade", (b) => `${fmtCount(b.errors)}, then ${fmtCount(b.errorsLeft)}`],
  [`Parities Alice disclosed in ${CASCADE_PASSES} passes`, (b) => fmtCount(b.parities)],
  ["Efficiency f_EC: parities over n·h(Q)", (b) => (b.fEC === null ? "none: h(0) = 0" : b.fEC.toFixed(3))],
  [`Verification: a ${CHECK_BITS}-bit hash from each side`, (b) => (b.verified ? "the two agree" : "they differ: block discarded")],
  ["Bits kept by the Toeplitz hash", (b) => `${fmtCount(b.finalBits)}${b.finalBits === 0 ? "" : b.sameFinalBits ? ", the same at both ends" : ", not the same at both ends"}`],
  [`Key bits spent on ${TAGS} tags, ${TAG_KEY_BITS} each`, (b) => `${fmtCount(b.tagKeyBits)}, over ${fmtCount(b.taggedBytes)} bytes of messages`],
  ["Bits gained: kept less spent", (b) => `${fmtCount(b.netBits)}${b.netBits < 0 ? ": the block costs more than it gives" : ""}`],
];

/** /bb84's block, distilled (lib/sim/bb84Distil.ts): what each step did, and the key bits it cost. `line` says which block, or why there is none. */
export default function Bb84BlockTable({ block, line }: { block: DistilledBlock | null; line: string }) {
  const cell: CSSProperties = { padding: "3px 8px 3px 0", borderBottom: `1px solid ${colors.border}`, verticalAlign: "top", textAlign: "left" };
  return (
    <table data-block-table style={{ borderCollapse: "collapse", fontSize: 12, lineHeight: 1.5, color: colors.textSec, width: "100%", maxWidth: 720 }}>
      <caption style={{ textAlign: "left", color: colors.textPri, padding: "4px 0" }}>
        One block of {fmtCount(BLOCK_BITS)} bits, distilled (simulated): {line}
      </caption>
      <tbody>
        {ROWS.map(([what, of]) => (
          <tr key={what}>
            <th scope="row" style={{ ...cell, fontWeight: 400, width: "50%" }}>{what}</th>
            <td style={{ ...cell, color: colors.textPri }}>{block ? of(block) : "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
