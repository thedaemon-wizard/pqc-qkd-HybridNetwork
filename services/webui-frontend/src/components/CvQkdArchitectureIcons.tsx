import type { JSX } from "react";

import { colors } from "../lib/commonStyles";

/** The icon kinds the CV-QKD figures use: a person, a laser source, a fibre, a detector, a beam splitter, a
 * heterodyne receiver (a beam splitter feeding two detectors), a key, a message, an encrypted tunnel, a key-manager
 * rack, a network node, an optical amplifier and a multiplexer. */
export type CvQkdIconKind =
  | "person" | "laser" | "fibre" | "detector" | "beamSplitter" | "heterodyne" | "key" | "message"
  | "tunnel" | "rack" | "node" | "amplifier" | "multiplexer";

/**
 * A small decorative icon for an architecture box. It is drawn in a 20x20 box and scaled to `size`; it carries
 * `data-icon` so the gates and the Chrome checks can count it. The box's text still names the actor or device, so
 * the icon is not the label.
 */
export function CvQkdIcon({ kind, x, y, size = 20, lit = true }: {
  kind: CvQkdIconKind; x: number; y: number; size?: number; lit?: boolean;
}): JSX.Element {
  // Unlit icons stay readable on the dark panels (text-secondary grey); lit ones take the accent colour.
  const colour = lit ? colors.accent : colors.textSec;
  const opacity = lit ? 1 : 0.8;
  return (
    <g data-icon={kind} transform={`translate(${x},${y}) scale(${size / 20})`} opacity={opacity}
       stroke={colour} fill="none" strokeWidth={1.4} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {kind === "person" && (
        <>
          <circle cx="10" cy="5.5" r="2.6" />
          <path d="M4.5 17.5c0-3.2 2.4-5.2 5.5-5.2s5.5 2 5.5 5.2" />
        </>
      )}
      {kind === "laser" && (
        <>
          <rect x="3" y="7" width="8" height="6" rx="1" />
          <path d="M11 10h6M14 7l3 3-3 3" />
        </>
      )}
      {kind === "fibre" && (
        <>
          <path d="M3 12c4-8 10 8 14-4" />
          <circle cx="5" cy="10" r="1" />
          <circle cx="15" cy="8" r="1" />
        </>
      )}
      {kind === "detector" && (
        <>
          <path d="M4 15h12v-5a6 6 0 0 0-12 0z" />
          <path d="M8 10v5M12 10v5" />
        </>
      )}
      {kind === "beamSplitter" && (
        <>
          <path d="M10 3l7 7-7 7-7-7z" />
          <path d="M10 3v14M3 10h14" />
        </>
      )}
      {kind === "heterodyne" && (
        <>
          {/* a 50:50 splitter (T_B = 1/2) whose two outputs each reach a detector, as Sun et al.'s Fig. 1 draws Bob */}
          <path d="M6 6l4 4-4 4-4-4z" />
          <path d="M2 10h8M6 6v8" />
          <path d="M12 4h6v4a3 3 0 0 1-6 0z" />
          <path d="M12 12h6v4a3 3 0 0 1-6 0z" />
          <path d="M10 10l2-4M10 10l2 4" />
        </>
      )}
      {kind === "key" && (
        <>
          <circle cx="6" cy="10" r="2.5" />
          <path d="M8.5 10h8M13 10v4M16 10v3" />
        </>
      )}
      {kind === "message" && (
        <>
          <rect x="4" y="5" width="12" height="10" rx="1" />
          <path d="M4 6l6 4 6-4" />
        </>
      )}
      {kind === "tunnel" && (
        <>
          <rect x="3" y="5" width="14" height="10" rx="2" />
          <path d="M7 10h6M10 7v6" />
        </>
      )}
      {kind === "rack" && (
        <>
          <rect x="4" y="3" width="12" height="14" rx="1" />
          <path d="M4 7h12M4 11h12M4 15h12" />
          <circle cx="7" cy="5" r="1" />
          <circle cx="7" cy="9" r="1" />
          <circle cx="7" cy="13" r="1" />
        </>
      )}
      {kind === "node" && (
        <>
          <circle cx="10" cy="10" r="4" />
          <path d="M10 2v4M10 14v4M2 10h4M14 10h4" />
        </>
      )}
      {kind === "amplifier" && (
        <>
          <path d="M3 15l7-10 7 10z" />
          <path d="M10 5v10" />
        </>
      )}
      {kind === "multiplexer" && (
        <>
          <path d="M3 5h14M3 10h14M3 15h14" />
          <path d="M7 5l3 5-3 5M13 5l-3 5 3 5" />
        </>
      )}
    </g>
  );
}
