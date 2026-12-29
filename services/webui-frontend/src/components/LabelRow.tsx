import type { CSSProperties, ReactNode } from "react";
import { colors } from "../lib/commonStyles";
import { useNarrowLayout } from "../lib/layout";

/** Between a label and its value, and between their lines where the row wraps below 768px. */
const ROW_GAP_PX = 12;
const NARROW_ROW_LINE_GAP_PX = 2;

/**
 * One label and its value, at the two ends of a line: /vpn, /pqc and /e2e.
 *
 * The gap and the shrink rules are needed. With a bare `space-between` nothing overflows, the value wraps, but label and
 * value abut: at a 700px content width /vpn read `ProposalAES_GCM_16-256/PRF_HMAC_SHA2_384/...` (measured on 2026-08-27,
 * first collision at about 900px). flexShrink 0 keeps the label whole, minWidth 0 lets the value wrap inside its own column.
 *
 * On a phone a whole label left the value one character's width (measured at 375px on 2026-09-26). So below 768px the row
 * may wrap: where label, gap and value do not fit on one line the value moves to the line below, kept on the right by
 * marginLeft auto, and a label wider than the whole row wraps between its words.
 */
export default function LabelRow({ k, v, style }: { k: string; v: ReactNode; style?: CSSProperties }) {
  const narrow = useNarrowLayout();
  return (
    <div style={{ display: "flex", justifyContent: "space-between",
                   gap: narrow ? `${NARROW_ROW_LINE_GAP_PX}px ${ROW_GAP_PX}px` : ROW_GAP_PX,
                   padding: "3px 0", fontSize: 13,
                   ...(narrow ? { flexWrap: "wrap" } : {}), ...style }}>
      <span style={{ color: colors.textSec, flexShrink: narrow ? 1 : 0 }}>{k}</span>
      <span style={{ fontFamily: "monospace", minWidth: 0, textAlign: "right",
                     overflowWrap: "anywhere",
                     ...(narrow ? { marginLeft: "auto" } : {}) }}>{v}</span>
    </div>
  );
}
